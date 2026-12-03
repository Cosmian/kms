//! HSM authorization regression tests that run without a real HSM.
//!
//! A minimal in-memory [`HSM`] (`FakeHsm`) is wrapped by the real [`HsmStore`] and
//! registered on a KMS as both the `hsm` objects store and crypto oracle, so the exact
//! server code paths (unwrap oracle, keyset resolution, permission store) are exercised.
//!
//! The fake "cipher" is a bitwise NOT: enough to tell plaintext from ciphertext.
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
};

use async_trait::async_trait;
use cosmian_kms_access::access::Access;
use cosmian_kms_interfaces::{
    CryptoAlgorithm, EncryptedContent, HSM, HsmKeyAlgorithm, HsmKeyPairIds, HsmKeypairAlgorithm,
    HsmObject, HsmObjectFilter, HsmStore, InterfaceError, InterfaceResult, KeyMaterial,
    KeyMetadata, KeyProvenance, KeyType, SigningAlgorithm, SigningKeyMetadata,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CertificateType, KeyWrapType},
        kmip_2_1::{
            KmipOperation,
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_attributes::Attributes,
            kmip_data_structures::{
                KeyBlock, KeyMaterial as KmipKeyMaterial, KeyValue, KeyWrappingSpecification,
            },
            kmip_objects::{Certificate, Object, ObjectType, SymmetricKey},
            kmip_operations::{Encrypt, Export, Import, Register},
            kmip_types::{
                CryptographicAlgorithm, EncodingOption, EncryptionKeyInformation, KeyFormatType,
                Link, LinkType, LinkedObjectIdentifier, UniqueIdentifier,
            },
            requests::{create_rsa_key_pair_request, symmetric_key_create_request},
        },
    },
    cosmian_kms_crypto::crypto::symmetric::rfc5649::rfc5649_wrap,
};
use openssl::x509::X509;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    config::ClapConfig,
    core::{
        KMS,
        wrapping::{ensure_kek_provenance, ensure_kek_wrapping, require_sensitive_bootstrap_kek},
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{https_clap_config, test_kms_with_config},
};

const ADMIN: &str = "hsm.admin@acme.com";
const GRANTEE: &str = "grantee@acme.com";
const OUTSIDER: &str = "outsider@acme.com";
const VICTIM: &str = "victim@acme.com";

/// HSM key used to "wrap" imported keys.
const HSM_KEY: &str = "hsm::0::wrapping_key";
/// Server KEK, configured as `key_encryption_key`.
const HSM_KEK: &str = "hsm::0::kek";
/// RSA-2048 server KEK of the fake HSM.
const HSM_RSA_KEK: &str = "hsm::0::rsa_kek";
/// Bare keyset name (= `rotate_name`) of an HSM keyset, and its single member.
const HSM_KEYSET: &str = "hsm::0::keyset";
const HSM_KEYSET_MEMBER: &str = "hsm::0::keyset_g1";

struct FakeKey {
    bytes: Zeroizing<Vec<u8>>,
    rotate_name: Option<String>,
    rotate_generation: Option<i32>,
}

/// Bytes held by one RSA-2048 OAEP (SHA-256) block.
const RSA_OAEP_CAPACITY: usize = 190;

/// The fake RSA key is the 256-byte key: its length is the RSA modulus size.
fn is_rsa(key: &FakeKey) -> bool {
    key.bytes.len() == 256
}

fn key_type(key_id: &[u8], key: &FakeKey) -> KeyType {
    match (is_rsa(key), key_id.ends_with(b"_pk")) {
        (false, _) => KeyType::AesKey,
        (true, false) => KeyType::RsaPrivateKey,
        (true, true) => KeyType::RsaPublicKey,
    }
}

/// In-memory AES-only HSM with a single slot (0).
struct FakeHsm {
    keys: Mutex<HashMap<Vec<u8>, FakeKey>>,
    fail_encrypt: bool,
    provenance: KeyProvenance,
}

impl FakeHsm {
    fn new(fail_encrypt: bool) -> Self {
        let plain = |byte| FakeKey {
            bytes: Zeroizing::new(vec![byte; 32]),
            rotate_name: None,
            rotate_generation: None,
        };
        let mut keys = HashMap::new();
        keys.insert(b"wrapping_key".to_vec(), plain(1));
        keys.insert(b"kek".to_vec(), plain(2));
        keys.insert(
            b"keyset_g1".to_vec(),
            FakeKey {
                rotate_name: Some(HSM_KEYSET.to_owned()),
                rotate_generation: Some(1),
                ..plain(3)
            },
        );
        keys.insert(
            b"rsa_kek".to_vec(),
            FakeKey {
                bytes: Zeroizing::new(vec![4; 256]),
                rotate_name: None,
                rotate_generation: None,
            },
        );
        keys.insert(
            b"rsa_kek_pk".to_vec(),
            FakeKey {
                bytes: Zeroizing::new(vec![4; 256]),
                rotate_name: None,
                rotate_generation: None,
            },
        );
        Self {
            keys: Mutex::new(keys),
            fail_encrypt,
            provenance: KeyProvenance {
                sensitive: Some(true),
                extractable: Some(false),
                never_extractable: Some(true),
                local: Some(true),
                local_is_reliable: true,
            },
        }
    }

    fn lock_keys(&self) -> InterfaceResult<MutexGuard<'_, HashMap<Vec<u8>, FakeKey>>> {
        self.keys.lock().map_err(|error| {
            InterfaceError::Default(format!("fake HSM key store lock failed: {error}"))
        })
    }
}

fn not_supported<T>() -> InterfaceResult<T> {
    Err(InterfaceError::NotSupported("fake HSM".to_owned()))
}

fn bitwise_not(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| !b).collect()
}

#[async_trait]
impl HSM for FakeHsm {
    async fn get_available_slot_list(&self) -> InterfaceResult<Vec<usize>> {
        Ok(vec![0])
    }

    async fn get_supported_algorithms(
        &self,
        _slot_id: usize,
    ) -> InterfaceResult<Vec<CryptoAlgorithm>> {
        Ok(vec![
            CryptoAlgorithm::AesGcm,
            CryptoAlgorithm::RsaOaepSha256,
        ])
    }

    async fn create_key<'a>(
        &'a self,
        _slot_id: usize,
        id: &'a [u8],
        _algorithm: HsmKeyAlgorithm,
        key_length_in_bits: usize,
        _sensitive: bool,
        _tags: &'a HashSet<String>,
    ) -> InterfaceResult<()> {
        let mut keys = self.lock_keys()?;
        if keys.contains_key(id) {
            return Err(InterfaceError::Default(
                "fake HSM key already exists".to_owned(),
            ));
        }
        keys.insert(
            id.to_vec(),
            FakeKey {
                bytes: Zeroizing::new(vec![0; key_length_in_bits / 8]),
                rotate_name: None,
                rotate_generation: None,
            },
        );
        Ok(())
    }

    async fn create_keypair<'a>(
        &'a self,
        _slot_id: usize,
        ids: HsmKeyPairIds<'a>,
        algorithm: HsmKeypairAlgorithm,
        key_length_in_bits: usize,
        _sensitive: bool,
        _tags: &'a HashSet<String>,
    ) -> InterfaceResult<()> {
        if !matches!(algorithm, HsmKeypairAlgorithm::RSA) {
            return not_supported();
        }
        let mut keys = self.lock_keys()?;
        if keys.contains_key(ids.private) || keys.contains_key(ids.public) {
            return Err(InterfaceError::Default(
                "fake HSM key pair already exists".to_owned(),
            ));
        }
        let key = || FakeKey {
            bytes: Zeroizing::new(vec![0; key_length_in_bits / 8]),
            rotate_name: None,
            rotate_generation: None,
        };
        keys.insert(ids.private.to_vec(), key());
        keys.insert(ids.public.to_vec(), key());
        Ok(())
    }

    async fn export(
        &self,
        _slot_id: usize,
        object_id: &[u8],
    ) -> InterfaceResult<Option<HsmObject>> {
        Ok(self.lock_keys()?.get(object_id).map(|key| {
            HsmObject::new(
                KeyMaterial::AesKey(key.bytes.clone()),
                String::from_utf8_lossy(object_id).into_owned(),
                HashSet::new(),
            )
        }))
    }

    async fn delete(&self, _slot_id: usize, _object_id: &[u8]) -> InterfaceResult<()> {
        not_supported()
    }

    async fn find(
        &self,
        _slot_id: usize,
        _object_filter: HsmObjectFilter,
    ) -> InterfaceResult<Vec<Vec<u8>>> {
        Ok(self.lock_keys()?.keys().cloned().collect())
    }

    async fn encrypt<'a>(
        &'a self,
        _slot_id: usize,
        key_id: &'a [u8],
        _algorithm: CryptoAlgorithm,
        data: &'a [u8],
        _iv_counter_nonce: &'a [u8],
    ) -> InterfaceResult<EncryptedContent> {
        if self.fail_encrypt {
            return Err(InterfaceError::Default(
                "simulated AES-GCM mechanism unavailable".to_owned(),
            ));
        }
        if self.lock_keys()?.get(key_id).is_some_and(is_rsa) {
            // RSA-OAEP with SHA-256 holds 256 - 2 * 32 - 2 bytes; the fake block is `len ‖ !data`
            if data.len() > RSA_OAEP_CAPACITY {
                return Err(InterfaceError::Default(
                    "simulated RSA-OAEP: data too long for one block".to_owned(),
                ));
            }
            let mut block = vec![0_u8; 256];
            block[0] =
                u8::try_from(data.len()).map_err(|e| InterfaceError::Default(e.to_string()))?;
            block[1..=data.len()].copy_from_slice(&bitwise_not(data));
            return Ok(EncryptedContent {
                ciphertext: block,
                ..EncryptedContent::default()
            });
        }
        Ok(EncryptedContent {
            ciphertext: bitwise_not(data),
            ..EncryptedContent::default()
        })
    }

    async fn decrypt(
        &self,
        _slot_id: usize,
        key_id: &[u8],
        _algorithm: CryptoAlgorithm,
        data: &[u8],
    ) -> InterfaceResult<Zeroizing<Vec<u8>>> {
        if self.lock_keys()?.get(key_id).is_some_and(is_rsa) {
            let len = usize::from(*data.first().unwrap_or(&0));
            let message = data.get(1..=len).ok_or_else(|| {
                InterfaceError::Default("simulated RSA-OAEP: invalid block".to_owned())
            })?;
            return Ok(Zeroizing::new(bitwise_not(message)));
        }
        Ok(Zeroizing::new(bitwise_not(data)))
    }

    async fn get_key_type(
        &self,
        _slot_id: usize,
        key_id: &[u8],
    ) -> InterfaceResult<Option<KeyType>> {
        Ok(self
            .lock_keys()?
            .get(key_id)
            .map(|key| key_type(key_id, key)))
    }

    async fn get_key_metadata(
        &self,
        _slot_id: usize,
        key_id: &[u8],
    ) -> InterfaceResult<Option<KeyMetadata>> {
        Ok(self.lock_keys()?.get(key_id).map(|key| KeyMetadata {
            key_type: key_type(key_id, key),
            key_length_in_bits: key.bytes.len() * 8,
            sensitive: false,
            id: String::from_utf8_lossy(key_id).into_owned(),
            tags: HashSet::new(),
            curve: None,
            start_date: None,
            end_date: None,
            rotate_name: key.rotate_name.clone(),
            rotate_generation: key.rotate_generation,
            usage: None,
        }))
    }

    async fn sign_with_metadata(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
        _resolve_algorithm: Box<
            dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
                + Send
                + Sync
                + 'static,
        >,
        _data: &[u8],
    ) -> InterfaceResult<Vec<u8>> {
        not_supported()
    }

    async fn verify_with_metadata(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
        _resolve_algorithm: Box<
            dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
                + Send
                + Sync
                + 'static,
        >,
        _data: &[u8],
        _signature: &[u8],
    ) -> InterfaceResult<bool> {
        not_supported()
    }

    async fn generate_random(&self, _slot_id: usize, _len: usize) -> InterfaceResult<Vec<u8>> {
        not_supported()
    }

    async fn seed_random(&self, _slot_id: usize, _seed: &[u8]) -> InterfaceResult<()> {
        not_supported()
    }

    async fn set_key_dates(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
        _start_date: Option<time::Date>,
        _end_date: Option<time::Date>,
    ) -> InterfaceResult<()> {
        not_supported()
    }

    async fn set_key_label(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
        _label: &str,
    ) -> InterfaceResult<()> {
        not_supported()
    }

    async fn get_key_provenance(
        &self,
        _slot_id: usize,
        key_id: &[u8],
    ) -> InterfaceResult<Option<KeyProvenance>> {
        if key_id == b"unreachable_kek" {
            return Err(InterfaceError::Default("HSM lookup failed".to_owned()));
        }
        Ok(self
            .lock_keys()?
            .contains_key(key_id)
            .then(|| self.provenance.clone()))
    }

    fn hsm_lib(&self) -> Option<&dyn std::any::Any> {
        None
    }
}

/// KMS on a fresh `SQLite` database with `FakeHsm` mounted under the `hsm` prefix.
async fn kms_with_fake_hsm(with_kek: bool) -> KResult<Arc<KMS>> {
    let mut conf = https_clap_config();
    if with_kek {
        conf.key_encryption_key = Some(HSM_KEK.to_owned());
        // force every read of a KEK-wrapped key through the unwrap path
        conf.db.disable_unwrapped_cache = true;
    }
    kms_with_fake_hsm_conf(conf).await
}

/// KMS built from `conf` with `FakeHsm` mounted on the `hsm` prefix.
async fn kms_with_fake_hsm_conf(conf: ClapConfig) -> KResult<Arc<KMS>> {
    kms_with_fake_hsm_conf_and_encrypt_failure(conf, false).await
}

async fn kms_with_fake_hsm_conf_and_encrypt_failure(
    conf: ClapConfig,
    fail_encrypt: bool,
) -> KResult<Arc<KMS>> {
    let hsm = FakeHsm::new(fail_encrypt);
    kms_with_fake_hsm_instance(conf, hsm).await
}

async fn kms_with_fake_hsm_instance(conf: ClapConfig, hsm: FakeHsm) -> KResult<Arc<KMS>> {
    let kms = Box::pin(test_kms_with_config(conf)).await?;
    let store = HsmStore::new(Arc::new(hsm), &[ADMIN.to_owned()], kms.vendor_id(), "hsm")
        .with_key_encryption_key(kms.params.key_wrapping_key.as_deref());
    kms.database
        .register_objects_store("hsm", Arc::new(store.clone()))
        .await;
    kms.register_crypto_oracle("hsm", Box::new(store)).await;
    Ok(kms)
}

#[tokio::test]
async fn unsupported_hsm_gcm_probe_blocks_startup() -> KResult<()> {
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(HSM_KEK.to_owned());
    let kms = kms_with_fake_hsm_conf_and_encrypt_failure(conf, true).await?;

    assert!(ensure_kek_wrapping(&kms).await.is_err());
    Ok(())
}

async fn kek_provenance_check(
    kek: &str,
    provenance: impl FnOnce(&mut KeyProvenance),
) -> KResult<()> {
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(kek.to_owned());
    let mut hsm = FakeHsm::new(false);
    provenance(&mut hsm.provenance);
    let kms = kms_with_fake_hsm_instance(conf, hsm).await?;
    ensure_kek_provenance(&kms).await
}

#[tokio::test]
async fn kek_provenance_accepts_a_sealed_local_key() -> KResult<()> {
    kek_provenance_check(HSM_KEK, |_| {}).await
}

#[tokio::test]
async fn kek_provenance_accepts_a_kek_that_does_not_exist_yet() -> KResult<()> {
    kek_provenance_check("hsm::0::future_kek", |p| p.extractable = Some(true)).await
}

#[tokio::test]
async fn bootstrap_kek_requires_explicit_sensitivity() -> KResult<()> {
    let kms = kms_with_fake_hsm(true).await?;
    let uid = UniqueIdentifier::TextString(HSM_KEK.to_owned());
    for object_type in [ObjectType::SymmetricKey, ObjectType::PrivateKey] {
        for sensitive in [None, Some(false)] {
            let err = require_sensitive_bootstrap_kek(&kms, object_type, Some(&uid), sensitive)
                .expect_err("a bootstrap KEK without Sensitive=true must be rejected");
            assert!(err.to_string().contains("Sensitive=true"), "{err}");
        }
        require_sensitive_bootstrap_kek(&kms, object_type, Some(&uid), Some(true))?;
    }

    Ok(())
}

#[tokio::test]
async fn create_rejects_bootstrap_kek_without_explicit_sensitivity() -> KResult<()> {
    let bootstrap_kek = "hsm::0::future_kek";
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(bootstrap_kek.to_owned());
    let kms = kms_with_fake_hsm_conf(conf).await?;
    for sensitive in [None, Some(false)] {
        let mut request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            Some(UniqueIdentifier::TextString(bootstrap_kek.to_owned())),
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        request.attributes.sensitive = sensitive;
        let err = kms
            .create(request, &UserId::from(ADMIN))
            .await
            .expect_err("a bootstrap KEK without Sensitive=true must be rejected");
        assert!(err.to_string().contains("Sensitive=true"), "{err}");
    }
    Ok(())
}

#[tokio::test]
async fn create_key_pair_rejects_bootstrap_rsa_kek_without_explicit_sensitivity() -> KResult<()> {
    let bootstrap_kek = "hsm::0::future_rsa_kek";
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(bootstrap_kek.to_owned());
    let kms = kms_with_fake_hsm_conf(conf).await?;
    for sensitive in [None, Some(false)] {
        let mut request = create_rsa_key_pair_request(
            VENDOR_ID_COSMIAN,
            Some(UniqueIdentifier::TextString(bootstrap_kek.to_owned())),
            EMPTY_TAGS,
            2048,
            false,
            None,
        )?;
        request
            .private_key_attributes
            .as_mut()
            .expect("the RSA request helper sets private-key attributes")
            .sensitive = sensitive;
        let err = kms
            .create_key_pair(request, &UserId::from(ADMIN))
            .await
            .expect_err("an RSA bootstrap KEK without Sensitive=true must be rejected");
        assert!(err.to_string().contains("Sensitive=true"), "{err}");
    }
    Ok(())
}

#[tokio::test]
async fn create_rejects_non_custodial_bootstrap_kek_but_leaves_it_in_the_hsm() -> KResult<()> {
    let bootstrap_kek = "hsm::0::future_kek";
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(bootstrap_kek.to_owned());
    let mut hsm = FakeHsm::new(false);
    hsm.provenance.extractable = Some(true);
    let kms = kms_with_fake_hsm_instance(conf, hsm).await?;
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(bootstrap_kek.to_owned())),
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        true,
        None,
    )?;

    let err = kms
        .create(request, &UserId::from(ADMIN))
        .await
        .expect_err("a bootstrap KEK that is extractable must be rejected");
    assert!(err.to_string().contains("CKA_EXTRACTABLE"), "{err}");
    assert_hsm_key_exists(&kms, bootstrap_kek, KeyType::AesKey).await?;
    Ok(())
}

#[tokio::test]
async fn create_key_pair_rejects_non_custodial_rsa_kek_but_leaves_it_in_the_hsm() -> KResult<()> {
    let bootstrap_kek = "hsm::0::future_rsa_kek";
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(bootstrap_kek.to_owned());
    let mut hsm = FakeHsm::new(false);
    hsm.provenance.extractable = Some(true);
    let kms = kms_with_fake_hsm_instance(conf, hsm).await?;
    let mut request = create_rsa_key_pair_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(bootstrap_kek.to_owned())),
        EMPTY_TAGS,
        2048,
        false,
        None,
    )?;
    request
        .private_key_attributes
        .as_mut()
        .expect("the RSA request helper sets private-key attributes")
        .sensitive = Some(true);

    let err = kms
        .create_key_pair(request, &UserId::from(ADMIN))
        .await
        .expect_err("a non-custodial RSA bootstrap KEK must be rejected");
    assert!(err.to_string().contains("CKA_EXTRACTABLE"), "{err}");
    assert_hsm_key_exists(&kms, bootstrap_kek, KeyType::RsaPrivateKey).await?;
    Ok(())
}

#[tokio::test]
async fn create_key_pair_inherits_bootstrap_sensitivity_from_common_attributes() -> KResult<()> {
    let bootstrap_kek = "hsm::0::future_rsa_kek";
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(bootstrap_kek.to_owned());
    let mut hsm = FakeHsm::new(false);
    hsm.provenance.extractable = Some(true);
    let kms = kms_with_fake_hsm_instance(conf, hsm).await?;
    let mut request = create_rsa_key_pair_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(bootstrap_kek.to_owned())),
        EMPTY_TAGS,
        2048,
        false,
        None,
    )?;
    request.common_attributes = Some(Attributes {
        sensitive: Some(true),
        ..Attributes::default()
    });
    request
        .private_key_attributes
        .as_mut()
        .expect("the RSA request helper sets private-key attributes")
        .sensitive = None;

    let err = kms
        .create_key_pair(request, &UserId::from(ADMIN))
        .await
        .expect_err("the invalid actual HSM provenance must still be rejected");
    assert!(err.to_string().contains("CKA_EXTRACTABLE"), "{err}");
    assert_hsm_key_exists(&kms, bootstrap_kek, KeyType::RsaPrivateKey).await?;
    Ok(())
}

async fn assert_hsm_key_exists(kms: &KMS, uid: &str, expected_type: KeyType) -> KResult<()> {
    let oracles = kms.crypto_oracles.read().await;
    let oracle = oracles.get("hsm").ok_or_else(|| {
        KmsError::ServerError("fake HSM crypto oracle is not registered".to_owned())
    })?;
    assert_eq!(
        oracle.get_key_type(uid).await?,
        Some(expected_type),
        "the rejected HSM key remains available for operator cleanup"
    );
    Ok(())
}

#[tokio::test]
async fn kek_provenance_refuses_when_the_hsm_lookup_fails() -> KResult<()> {
    let err = kek_provenance_check("hsm::0::unreachable_kek", |_| {})
        .await
        .expect_err("a failed HSM lookup must not be read as a missing KEK");
    assert!(err.to_string().contains("HSM lookup failed"), "{err}");
    Ok(())
}

#[tokio::test]
async fn kek_provenance_refuses_an_extractable_kek() -> KResult<()> {
    let err = kek_provenance_check(HSM_KEK, |p| {
        p.extractable = Some(true);
        p.sensitive = Some(false);
    })
    .await
    .expect_err("an extractable KEK must be refused");
    let msg = err.to_string();
    assert!(msg.contains("CKA_EXTRACTABLE"), "{msg}");
    assert!(msg.contains("CKA_SENSITIVE"), "{msg}");
    Ok(())
}

#[tokio::test]
async fn kek_provenance_refuses_an_unreadable_attribute() -> KResult<()> {
    let err = kek_provenance_check(HSM_KEK, |p| p.never_extractable = None)
        .await
        .expect_err("an unreadable attribute must be refused");
    assert!(err.to_string().contains("CKA_NEVER_EXTRACTABLE"), "{err}");
    Ok(())
}

#[tokio::test]
async fn kek_provenance_refuses_an_imported_kek_on_a_reliable_hsm() -> KResult<()> {
    let err = kek_provenance_check(HSM_KEK, |p| p.local = Some(false))
        .await
        .expect_err("an imported KEK must be refused");
    assert!(err.to_string().contains("CKA_LOCAL"), "{err}");
    Ok(())
}

#[tokio::test]
async fn kek_provenance_accepts_an_imported_kek_when_local_is_unreliable() -> KResult<()> {
    kek_provenance_check(HSM_KEK, |p| {
        p.local = Some(false);
        p.local_is_reliable = false;
    })
    .await
}

async fn grant(kms: &KMS, uid: &str, user: &str, op: KmipOperation) -> KResult<()> {
    let access = Access {
        unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
        user_id: user.to_owned(),
        operation_types: vec![op],
    };
    kms.grant_access(&access, &UserId::from(ADMIN)).await
}

/// A 32-byte "wrapped" AES key whose wrapping key is the HSM key `wrapping_key_uid`.
fn key_wrapped_by(wrapping_key_uid: &str, ciphertext: &[u8]) -> Object {
    let key_wrapping_data = KeyWrappingSpecification {
        encryption_key_information: Some(EncryptionKeyInformation {
            unique_identifier: UniqueIdentifier::TextString(wrapping_key_uid.to_owned()),
            cryptographic_parameters: None,
        }),
        encoding_option: Some(EncodingOption::NoEncoding),
        ..KeyWrappingSpecification::default()
    }
    .get_key_wrapping_data();
    Object::SymmetricKey(SymmetricKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Raw,
            key_compression_type: None,
            key_value: Some(KeyValue::ByteString(ciphertext.to_vec().into())),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            key_wrapping_data: Some(key_wrapping_data),
        },
    })
}

/// `Import` the object as `user`, with the requested `key_wrap_type`.
async fn import_as(
    kms: &KMS,
    user: &str,
    object: Object,
    key_wrap_type: Option<KeyWrapType>,
) -> KResult<String> {
    let request = Import {
        unique_identifier: UniqueIdentifier::TextString(Uuid::new_v4().to_string()),
        object_type: ObjectType::SymmetricKey,
        replace_existing: None,
        key_wrap_type,
        attributes: Attributes::default(),
        object,
    };
    Ok(kms
        .import(request, &UserId::from(user))
        .await?
        .unique_identifier
        .to_string())
}

/// `Import` the object, asking the server to unwrap it, as `user`.
async fn import_unwrapped(kms: &KMS, user: &str, object: Object) -> KResult<String> {
    import_as(kms, user, object, Some(KeyWrapType::NotWrapped)).await
}

async fn is_stored_wrapped_by(kms: &KMS, uid: &str, wrapping_key_uid: &str) -> KResult<bool> {
    let owm = kms
        .database
        .retrieve_object_arc(uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.to_owned()))?;
    Ok(owm
        .object()
        .key_block()?
        .key_wrapping_data
        .as_ref()
        .and_then(|data| data.encryption_key_information.as_ref())
        .and_then(|info| info.unique_identifier.as_str())
        == Some(wrapping_key_uid))
}

async fn stored_key_bytes(kms: &KMS, uid: &str) -> KResult<Vec<u8>> {
    let owm = kms
        .database
        .retrieve_object_arc(uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.to_owned()))?;
    Ok(owm.object().key_block()?.key_bytes()?.to_vec())
}

async fn encrypt(kms: &KMS, user: &str, uid: &str) -> KResult<()> {
    let request = Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
        data: Some(b"plaintext".to_vec().into()),
        ..Encrypt::default()
    };
    kms.encrypt(request, &UserId::from(user)).await?;
    Ok(())
}

/// Importing a key "wrapped" by an HSM key decrypts it with that key: only the HSM
/// key's owners (HSM admins) and users holding an explicit `Decrypt` grant may do so.
///
/// Guards: COSMIAN-2025-009 (HSM unwrap bypassed KMS permission checks)
#[tokio::test]
async fn test_hsm_unwrap_on_import_requires_decrypt_grant() -> KResult<()> {
    let kms = kms_with_fake_hsm(false).await?;
    let ciphertext = [0x0F_u8; 32];

    // No grant at all: denied, and nothing is decrypted
    let denied = import_unwrapped(&kms, OUTSIDER, key_wrapped_by(HSM_KEY, &ciphertext)).await;
    assert!(
        matches!(denied, Err(KmsError::Unauthorized(_))),
        "an ungranted user must not unwrap with an HSM key: {denied:?}"
    );

    // `Encrypt` (or `Get`) does not imply the right to decrypt with an HSM key
    grant(&kms, HSM_KEY, GRANTEE, KmipOperation::Encrypt).await?;
    grant(&kms, HSM_KEY, GRANTEE, KmipOperation::Get).await?;
    let denied = import_unwrapped(&kms, GRANTEE, key_wrapped_by(HSM_KEY, &ciphertext)).await;
    assert!(
        matches!(denied, Err(KmsError::Unauthorized(_))),
        "Encrypt/Get grants must not allow unwrapping with an HSM key: {denied:?}"
    );

    // Explicit `Decrypt` grant: allowed
    grant(&kms, HSM_KEY, GRANTEE, KmipOperation::Decrypt).await?;
    let uid = import_unwrapped(&kms, GRANTEE, key_wrapped_by(HSM_KEY, &ciphertext)).await?;
    assert_eq!(
        stored_key_bytes(&kms, &uid).await?,
        bitwise_not(&ciphertext)
    );

    // HSM admin (owner): allowed
    let uid = import_unwrapped(&kms, ADMIN, key_wrapped_by(HSM_KEY, &ciphertext)).await?;
    assert_eq!(
        stored_key_bytes(&kms, &uid).await?,
        bitwise_not(&ciphertext)
    );
    Ok(())
}

/// The server KEK keeps unwrapping every user's keys at rest, but it is not a
/// decryption oracle for caller-supplied ciphertexts.
#[tokio::test]
async fn test_hsm_kek_unwraps_at_rest_but_not_on_import() -> KResult<()> {
    let kms = kms_with_fake_hsm(true).await?;

    // A non-admin user's key is wrapped at rest by the HSM KEK...
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    let uid = kms
        .create(request, &UserId::from(OUTSIDER))
        .await?
        .unique_identifier
        .to_string();
    let stored = kms
        .database
        .retrieve_object_arc(&uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.clone()))?;
    assert!(
        stored.object().is_wrapped(),
        "the key must be KEK-wrapped at rest"
    );

    // ...and remains usable by that user (unwrapped cache disabled)
    encrypt(&kms, OUTSIDER, &uid).await?;

    // The same user cannot have arbitrary data decrypted by the KEK through Import
    let denied = import_unwrapped(&kms, OUTSIDER, key_wrapped_by(HSM_KEK, &[0x0F; 32])).await;
    assert!(
        matches!(denied, Err(KmsError::Unauthorized(_))),
        "Import must not turn the server KEK into a decryption oracle: {denied:?}"
    );
    Ok(())
}

#[tokio::test]
async fn server_hsm_kek_provenance_is_checked_before_wrapping() -> KResult<()> {
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(HSM_KEK.to_owned());
    let mut hsm = FakeHsm::new(false);
    hsm.provenance.extractable = Some(true);
    let kms = kms_with_fake_hsm_instance(conf, hsm).await?;

    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    let err = kms
        .create(request, &UserId::from(OUTSIDER))
        .await
        .expect_err("a non-custodial server KEK must not wrap stored keys");
    assert!(err.to_string().contains("CKA_EXTRACTABLE"), "{err}");
    Ok(())
}

/// Storing a caller-supplied key block wrapped by the server KEK amounts to decrypting it
/// with the KEK (stored keys are unwrapped with the KEK for any user, so a later
/// `Get`/`Export` returns the decryption): only users allowed to decrypt with the KEK may do
/// it. Other imports keep working.
#[tokio::test]
async fn test_kek_wrapped_import_is_refused() -> KResult<()> {
    let kms = kms_with_fake_hsm(true).await?;
    let ciphertext = [0x0F_u8; 32];

    // Import and Register of a KEK-wrapped key block (also via the KEK `_pk` alias) by a user
    // who may not decrypt with the KEK — even holding Encrypt and Get on it: refused
    grant(&kms, HSM_KEK, OUTSIDER, KmipOperation::Encrypt).await?;
    grant(&kms, HSM_KEK, OUTSIDER, KmipOperation::Get).await?;
    let kek_pk = format!("{HSM_KEK}_pk");
    for kek_uid in [HSM_KEK, kek_pk.as_str()] {
        let refused = import_as(&kms, OUTSIDER, key_wrapped_by(kek_uid, &ciphertext), None).await;
        assert!(
            matches!(refused, Err(KmsError::InvalidRequest(_))),
            "a key wrapped by the server KEK ({kek_uid}) must not be imported: {refused:?}"
        );
    }
    let register = Register {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes::default(),
        object: key_wrapped_by(HSM_KEK, &ciphertext),
        protection_storage_masks: None,
    };
    let refused = kms.register(register, &UserId::from(OUTSIDER)).await;
    assert!(
        matches!(refused, Err(KmsError::InvalidRequest(_))),
        "a key wrapped by the server KEK must not be registered: {refused:?}"
    );

    // The HSM admin, and a user granted Decrypt on the KEK: accepted, wrapped again by the KEK
    // (bound to the new row), and Get unwraps it
    grant(&kms, HSM_KEK, GRANTEE, KmipOperation::Decrypt).await?;
    for user in [ADMIN, GRANTEE] {
        for kek_uid in [HSM_KEK, kek_pk.as_str()] {
            let uid = import_as(&kms, user, key_wrapped_by(kek_uid, &ciphertext), None).await?;
            // stored wrapped by the KEK itself, bound to the new row, also when named by its alias
            assert!(is_stored_wrapped_by(&kms, &uid, HSM_KEK).await?);
            assert_eq!(
                export_unwrapped_bytes(&kms, user, &uid).await?,
                bitwise_not(&ciphertext)
            );
        }
    }

    // A plain key is imported and wrapped by the KEK at rest
    let plain = Object::SymmetricKey(SymmetricKey {
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Raw,
            key_compression_type: None,
            key_value: Some(KeyValue::Structure {
                key_material: KmipKeyMaterial::ByteString(vec![7; 32].into()),
                attributes: None,
            }),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            key_wrapping_data: None,
        },
    });
    let uid = import_as(&kms, OUTSIDER, plain, None).await?;
    assert!(is_stored_wrapped_by(&kms, &uid, HSM_KEK).await?);

    // A key wrapped by another key is stored as-is
    let uid = import_as(&kms, OUTSIDER, key_wrapped_by(HSM_KEY, &ciphertext), None).await?;
    assert!(is_stored_wrapped_by(&kms, &uid, HSM_KEY).await?);
    Ok(())
}

/// `Export` the key `uid` unwrapped (`KeyWrapType::NotWrapped`), as `user`.
async fn export_unwrapped(kms: &KMS, user: &str, uid: &str) -> KResult<Object> {
    let export = Export {
        unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
        key_wrap_type: Some(KeyWrapType::NotWrapped),
        ..Export::default()
    };
    Ok(kms.export(export, &UserId::from(user)).await?.object)
}

async fn export_unwrapped_bytes(kms: &KMS, user: &str, uid: &str) -> KResult<Vec<u8>> {
    Ok(export_unwrapped(kms, user, uid)
        .await?
        .key_block()?
        .key_bytes()?
        .to_vec())
}

/// Replace the wrapping key UID recorded in the wrapped `object`.
fn set_wrapping_key_uid(object: &mut Object, wrapping_key_uid: UniqueIdentifier) -> KResult<()> {
    object
        .key_block_mut()?
        .key_wrapping_data
        .as_mut()
        .and_then(|data| data.encryption_key_information.as_mut())
        .ok_or_else(|| KmsError::ServerError("the object is not wrapped".to_owned()))?
        .unique_identifier = wrapping_key_uid;
    Ok(())
}

/// One of `user`'s own RSA public keys.
async fn own_public_key(kms: &KMS, user: &str) -> KResult<Object> {
    let request =
        create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?;
    let public_key = kms
        .create_key_pair(request, &UserId::from(user))
        .await?
        .public_key_unique_identifier
        .to_string();
    export_unwrapped(kms, user, &public_key).await
}

/// Any certificate (certificates are not wrapped at rest, whatever the KEK).
fn a_certificate() -> KResult<Object> {
    let pem = include_bytes!("../../../../../test_data/certificates/client_server/ca/ca.crt");
    Ok(Object::Certificate(Certificate {
        certificate_type: CertificateType::X509,
        certificate_value: X509::from_pem(pem)?.to_der()?,
    }))
}

/// As `user`, `Import` `object` (a public key or certificate) under `uid` with a
/// `PrivateKeyLink` to `private_key_uid`: a user-made alias of that key.
async fn import_alias(
    kms: &KMS,
    user: &str,
    uid: &str,
    private_key_uid: &str,
    object: Object,
) -> KResult<()> {
    let request = Import {
        unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
        object_type: object.object_type(),
        replace_existing: None,
        key_wrap_type: None,
        attributes: Attributes {
            link: Some(vec![Link {
                link_type: LinkType::PrivateKeyLink,
                linked_object_identifier: LinkedObjectIdentifier::TextString(
                    private_key_uid.to_owned(),
                ),
            }]),
            ..Attributes::default()
        },
        object,
    };
    kms.import(request, &UserId::from(user)).await?;
    Ok(())
}

/// A user holding only `Create` and a ciphertext `wrapped` under the server KEK `kek` cannot
/// have it decrypted through an alias (`alias_object`, a public key or certificate) whose
/// `PrivateKeyLink` points at the KEK.
async fn assert_kek_alias_is_no_oracle(
    kms: &KMS,
    kek: &str,
    wrapped: &Object,
    alias_object: &Object,
) -> KResult<()> {
    let wrapped_by = |alias: &str| -> KResult<Object> {
        let mut object = wrapped.clone();
        set_wrapping_key_uid(&mut object, UniqueIdentifier::TextString(alias.to_owned()))?;
        Ok(object)
    };

    // The alias exists: storing a block wrapped by it is refused
    let alias = format!("alias-{}", Uuid::new_v4());
    import_alias(kms, OUTSIDER, &alias, kek, alias_object.clone()).await?;
    let refused = import_as(kms, OUTSIDER, wrapped_by(&alias)?, None).await;
    assert!(
        matches!(refused, Err(KmsError::InvalidRequest(_))),
        "a key wrapped by an alias of the server KEK must not be imported: {refused:?}"
    );

    // The block is stored before the alias exists: reading it unwrapped is refused
    let alias = format!("alias-{}", Uuid::new_v4());
    let uid = import_as(kms, OUTSIDER, wrapped_by(&alias)?, None).await?;
    import_alias(kms, OUTSIDER, &alias, kek, alias_object.clone()).await?;
    let leaked = export_unwrapped(kms, OUTSIDER, &uid).await.map(|_| ());
    assert!(
        leaked.is_err(),
        "the server KEK must not decrypt through a user-made alias: {leaked:?}"
    );
    Ok(())
}

/// HSM KEK (exportable): a user-made alias of the KEK is no decryption oracle.
#[tokio::test]
async fn test_hsm_kek_alias_is_no_decryption_oracle() -> KResult<()> {
    let kms = kms_with_fake_hsm(true).await?;
    // the fake HSM KEK exports its bytes ([2; 32]): unwrapping through an alias runs in software
    let wrapped = key_wrapped_by("alias", &rfc5649_wrap(&[0x5A; 32], &[2; 32])?);
    for alias_object in [own_public_key(&kms, OUTSIDER).await?, a_certificate()?] {
        assert_kek_alias_is_no_oracle(&kms, HSM_KEK, &wrapped, &alias_object).await?;
    }
    Ok(())
}

/// KMS whose `key_encryption_key` is the database key `kek` owned by `ADMIN`: an AES key, or
/// an RSA private key wrapping with RSA-OAEP.
async fn kms_with_db_kek(kek: &str, rsa: bool) -> KResult<Arc<KMS>> {
    let conf = https_clap_config();
    let sqlite_path = conf.db.sqlite_path.clone();
    let kms = Box::pin(test_kms_with_config(conf)).await?;
    let kek_uid = Some(UniqueIdentifier::TextString(kek.to_owned()));
    if rsa {
        let request =
            create_rsa_key_pair_request(VENDOR_ID_COSMIAN, kek_uid, EMPTY_TAGS, 2048, false, None)?;
        kms.create_key_pair(request, &UserId::from(ADMIN)).await?;
    } else {
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            kek_uid,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        kms.create(request, &UserId::from(ADMIN)).await?;
    }
    drop(kms);

    let mut conf = https_clap_config();
    conf.db.sqlite_path = sqlite_path;
    conf.db.disable_unwrapped_cache = true;
    conf.key_encryption_key = Some(kek.to_owned());
    conf.key_encryption_key_wrapping_algorithm = rsa.then(|| "rsa-oaep".to_owned());
    Box::pin(test_kms_with_config(conf)).await
}

/// A key of `VICTIM`, wrapped at rest by the server KEK: its stored (wrapped) object, and the
/// key bytes `VICTIM` reads back.
async fn victim_key(kms: &KMS) -> KResult<(Object, Vec<u8>)> {
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    let uid = kms
        .create(request, &UserId::from(VICTIM))
        .await?
        .unique_identifier
        .to_string();
    let stored = kms
        .database
        .retrieve_object_arc(&uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.clone()))?
        .object()
        .clone();
    assert!(stored.is_wrapped(), "the key must be KEK-wrapped at rest");
    // the owner reads its key at rest (unwrapped cache disabled)
    Ok((stored, export_unwrapped_bytes(kms, VICTIM, &uid).await?))
}

/// Database KEK (AES, and RSA): a user-made alias of the KEK is no decryption oracle, while
/// at-rest reads and imports by users allowed to decrypt with the KEK keep working.
#[tokio::test]
async fn test_db_kek_alias_is_no_decryption_oracle() -> KResult<()> {
    for rsa in [false, true] {
        let kek = format!("kek-{}", Uuid::new_v4());
        let kms = kms_with_db_kek(&kek, rsa).await?;
        let (wrapped, secret) = victim_key(&kms).await?;
        let alias_objects = vec![a_certificate()?, own_public_key(&kms, OUTSIDER).await?];
        for alias_object in &alias_objects {
            assert_kek_alias_is_no_oracle(&kms, &kek, &wrapped, alias_object).await?;
        }

        // The KEK owner, and a user granted Decrypt on the KEK: the KEK-wrapped block is
        // accepted and reads back unwrapped
        grant(&kms, &kek, GRANTEE, KmipOperation::Decrypt).await?;
        for user in [ADMIN, GRANTEE] {
            let uid = import_as(&kms, user, wrapped.clone(), None).await?;
            assert_eq!(export_unwrapped_bytes(&kms, user, &uid).await?, secret);
        }
    }
    Ok(())
}

/// A numeric `UniqueIdentifier` naming the KEK is the KEK: storing a block wrapped by it needs
/// the right to decrypt with the KEK.
#[tokio::test]
async fn test_numeric_kek_uid_wrapped_import_is_refused() -> KResult<()> {
    let kms = kms_with_db_kek("42", false).await?;
    let (mut wrapped, secret) = victim_key(&kms).await?;
    set_wrapping_key_uid(&mut wrapped, UniqueIdentifier::Integer(42))?;

    let refused = import_as(&kms, OUTSIDER, wrapped.clone(), None).await;
    assert!(
        matches!(refused, Err(KmsError::InvalidRequest(_))),
        "a key wrapped by the numeric server KEK UID must not be imported: {refused:?}"
    );
    let uid = import_as(&kms, ADMIN, wrapped, None).await?;
    assert_eq!(export_unwrapped_bytes(&kms, ADMIN, &uid).await?, secret);
    Ok(())
}

/// A bare HSM base UID resolves to the latest keyset member: the caller must be
/// authorized on that member, and a refusal must not reveal it exists.
///
/// Guards: COSMIAN-2026-037 (existence and state oracle in key selection)
#[tokio::test]
async fn test_bare_hsm_keyset_uid_requires_grant() -> KResult<()> {
    let kms = kms_with_fake_hsm(false).await?;

    let denied = encrypt(&kms, OUTSIDER, HSM_KEYSET).await;
    assert!(
        matches!(denied, Err(KmsError::ItemNotFound(_))),
        "an ungranted user must not use a bare HSM keyset UID: {denied:?}"
    );

    grant(&kms, HSM_KEYSET_MEMBER, GRANTEE, KmipOperation::Decrypt).await?;
    let denied = encrypt(&kms, GRANTEE, HSM_KEYSET).await;
    assert!(
        matches!(denied, Err(KmsError::Unauthorized(_))),
        "a Decrypt grant must not allow Encrypt with a keyset member: {denied:?}"
    );

    grant(&kms, HSM_KEYSET_MEMBER, GRANTEE, KmipOperation::Encrypt).await?;
    encrypt(&kms, GRANTEE, HSM_KEYSET).await?;
    encrypt(&kms, ADMIN, HSM_KEYSET).await?;
    Ok(())
}

/// `Create` a 256-bit AES key wrapped at rest by the HSM key `wrapping_key_uid`, as `user`.
async fn create_key_wrapped_by(kms: &KMS, user: &str, wrapping_key_uid: &str) -> KResult<String> {
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        Some(&wrapping_key_uid.to_owned()),
    )?;
    Ok(kms
        .create(request, &UserId::from(user))
        .await?
        .unique_identifier
        .to_string())
}

/// Wrapping with an HSM key encrypts with it: like a direct Encrypt, it needs HSM admin
/// rights or an explicit `Encrypt` grant (`Get` is no wildcard), and using the wrapped key
/// afterwards needs `Decrypt` on the HSM key.
#[tokio::test]
async fn test_hsm_wrap_requires_encrypt_grant() -> KResult<()> {
    let kms = kms_with_fake_hsm(false).await?;

    grant(&kms, HSM_KEY, GRANTEE, KmipOperation::Get).await?;
    let denied = create_key_wrapped_by(&kms, GRANTEE, HSM_KEY).await;
    assert!(
        matches!(denied, Err(KmsError::Unauthorized(_))),
        "a Get grant must not allow wrapping with an HSM key: {denied:?}"
    );

    grant(&kms, HSM_KEY, GRANTEE, KmipOperation::Encrypt).await?;
    let uid = create_key_wrapped_by(&kms, GRANTEE, HSM_KEY).await?;
    // the creation warmed the unwrapped cache: using the key still needs Decrypt on HSM_KEY
    let denied = encrypt(&kms, GRANTEE, &uid).await;
    assert!(
        denied.is_err(),
        "using a key wrapped by an HSM key needs Decrypt on it: {denied:?}"
    );
    grant(&kms, HSM_KEY, GRANTEE, KmipOperation::Decrypt).await?;
    encrypt(&kms, GRANTEE, &uid).await?;

    create_key_wrapped_by(&kms, ADMIN, HSM_KEY).await?;
    Ok(())
}

/// The unwrapped cache is shared by all users: a hit must be authorized exactly like a
/// miss, whoever warmed the cache.
#[tokio::test]
async fn test_unwrapped_cache_hit_is_authorized_like_a_miss() -> KResult<()> {
    for disable_unwrapped_cache in [false, true] {
        let mut conf = https_clap_config();
        conf.db.disable_unwrapped_cache = disable_unwrapped_cache;
        let kms = kms_with_fake_hsm_conf(conf).await?;

        // ADMIN's key K, wrapped by the HSM key H, is read by ADMIN (warming the cache)
        let uid = create_key_wrapped_by(&kms, ADMIN, HSM_KEY).await?;
        encrypt(&kms, ADMIN, &uid).await?;

        // OUTSIDER may use K but not H: denied, cache hit or miss
        grant(&kms, &uid, OUTSIDER, KmipOperation::Encrypt).await?;
        grant(&kms, &uid, OUTSIDER, KmipOperation::Decrypt).await?;
        let denied = encrypt(&kms, OUTSIDER, &uid).await;
        assert!(
            denied
                .as_ref()
                .is_err_and(|e| e.to_string().contains("permission to unwrap")),
            "unwrapped cache disabled: {disable_unwrapped_cache}; a user without Decrypt on \
             the wrapping HSM key must not use the wrapped key: {denied:?}"
        );

        grant(&kms, HSM_KEY, OUTSIDER, KmipOperation::Decrypt).await?;
        encrypt(&kms, OUTSIDER, &uid).await?;
    }
    Ok(())
}

/// An HSM RSA-2048 KEK wraps with plain RSA-OAEP while the bound object fits one block, and
/// with `CKM_RSA_AES_KEY_WRAP` (RSA-OAEP of an ephemeral AES key + AES-KWP) beyond: a 100-character
/// UID exceeds the 190 bytes of one block.
#[tokio::test]
async fn test_hsm_rsa_kek_wraps_objects_larger_than_an_oaep_block() -> KResult<()> {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::PaddingMethod;

    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(HSM_RSA_KEK.to_owned());
    conf.db.disable_unwrapped_cache = true;
    let kms = kms_with_fake_hsm_conf(conf).await?;
    let long_uid = "u".repeat(100);
    let mut uids = Vec::new();
    for uid in [None, Some(UniqueIdentifier::TextString(long_uid.clone()))] {
        let request = symmetric_key_create_request(
            VENDOR_ID_COSMIAN,
            uid,
            256,
            CryptographicAlgorithm::AES,
            EMPTY_TAGS,
            false,
            None,
        )?;
        uids.push(
            kms.create(request, &UserId::from(OUTSIDER))
                .await?
                .unique_identifier
                .to_string(),
        );
    }
    for (uid, expected) in uids.iter().zip([PaddingMethod::OAEP, PaddingMethod::None]) {
        let stored = kms
            .database
            .retrieve_object_arc(uid)
            .await?
            .ok_or_else(|| KmsError::ItemNotFound(uid.clone()))?;
        let padding = stored
            .object()
            .key_block()?
            .key_wrapping_data
            .as_ref()
            .and_then(|data| data.encryption_key_information.as_ref())
            .and_then(|info| info.cryptographic_parameters.as_ref())
            .and_then(|parameters| parameters.padding_method);
        assert_eq!(padding, Some(expected), "{uid}");
        // the unwrapped cache is disabled: this unwraps the stored key with the HSM
        encrypt(&kms, OUTSIDER, uid).await?;
    }
    Ok(())
}
