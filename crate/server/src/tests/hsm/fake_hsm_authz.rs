//! HSM authorization regression tests that run without a real HSM.
//!
//! A minimal in-memory [`HSM`] (`FakeHsm`) is wrapped by the real [`HsmStore`] and
//! registered on a KMS as both the `hsm` objects store and crypto oracle, so the exact
//! server code paths (unwrap oracle, keyset resolution, permission store) are exercised.
//!
//! The fake "cipher" is a bitwise NOT: enough to tell plaintext from ciphertext.
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use cosmian_kms_access::access::Access;
use cosmian_kms_interfaces::{
    CryptoAlgorithm, EcCurve, EcPublicKeyMaterial, EcdhRewrap, EncryptedContent, HSM,
    HsmKeyAlgorithm, HsmKeyPairIds, HsmKeypairAlgorithm, HsmObject, HsmObjectFilter, HsmStore,
    InterfaceError, InterfaceResult, KeyMaterial, KeyMetadata, KeyType, KeyWrapAlgorithm,
    RsaPublicKeyMaterial, SigningAlgorithm, SigningKeyMetadata,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{
            BlockCipherMode, CertificateType, CryptographicUsageMask, HashingAlgorithm,
            KeyWrapType, PaddingMethod, State,
        },
        kmip_2_1::{
            KmipOperation,
            extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            kmip_attributes::Attributes,
            kmip_data_structures::{
                KeyBlock, KeyMaterial as KmipKeyMaterial, KeyValue, KeyWrappingSpecification,
            },
            kmip_objects::{Certificate, Object, ObjectType, SymmetricKey},
            kmip_operations::{Encrypt, Export, Import, ReKey, Register},
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, EncodingOption,
                EncryptionKeyInformation, KeyFormatType, Link, LinkType, LinkedObjectIdentifier,
                UniqueIdentifier,
            },
            requests::{create_rsa_key_pair_request, symmetric_key_create_request},
        },
    },
    cosmian_kms_crypto::{
        crypto::{
            KmsRng,
            kdf::x963_kdf::x963_kdf_sha256,
            rsa::{
                ckm_rsa_aes_key_wrap::ckm_rsa_aes_key_wrap,
                ckm_rsa_pkcs_oaep::{ckm_rsa_pkcs_oaep_key_unwrap, ckm_rsa_pkcs_oaep_key_wrap},
            },
            symmetric::{rfc3394::rfc3394_wrap, rfc5649::rfc5649_wrap},
        },
        openssl::kmip_public_key_to_openssl,
    },
};
use openssl::{
    bn::BigNumContext,
    derive::Deriver,
    ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
    nid::Nid,
    pkey::{PKey, Private, Public},
    rsa::Rsa,
    x509::X509,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    config::ClapConfig,
    core::{
        KMS,
        wrapping::{
            KEK_RSA_AES_REWRAPPED_PARAM, ensure_kek_wrapping, rewrap_with_rsa_aes_key_wrap,
        },
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::{
        hsm::symmetric_dek::{symmetric_decrypt, symmetric_encrypt},
        test_utils::{get_tmp_sqlite_path, https_clap_config, test_kms_with_config},
    },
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
/// Real RSA-2048 server KEK of the fake HSM (`FakeHsm::with_transport_keys`).
const TRANSPORT_KEK: &str = "hsm::0::transport_kek";
const TRANSPORT_KEK_ID: &[u8] = b"transport_kek";
const TRANSPORT_KEK_PK_ID: &[u8] = b"transport_kek_pk";
/// Real EC P-256 transport key of the fake HSM (`FakeHsm::with_transport_keys`).
const TRANSPORT_KEY: &str = "hsm::0::transport";
const TRANSPORT_KEY_ID: &[u8] = b"transport";
const TRANSPORT_KEY_PK_ID: &[u8] = b"transport_pk";
/// Bare keyset name (= `rotate_name`) of an HSM keyset, and its single member.
const HSM_KEYSET: &str = "hsm::0::keyset";
const HSM_KEYSET_MEMBER: &str = "hsm::0::keyset_g1";

struct FakeKey {
    bytes: Zeroizing<Vec<u8>>,
    rotate_name: Option<String>,
    rotate_generation: Option<i32>,
    /// A sensitive key cannot be exported: only `C_WrapKey` gets it out.
    sensitive: bool,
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
    keys: HashMap<Vec<u8>, FakeKey>,
    fail_encrypt: bool,
    /// Number of `decrypt` calls received, i.e. KMS to HSM round trips on the unwrap path.
    decrypt_calls: AtomicUsize,
    /// Length of the data given to the last `decrypt` call.
    last_decrypt_len: AtomicUsize,
    /// Number of `wrap_key` (`C_WrapKey`) calls received.
    wrap_key_calls: AtomicUsize,
    /// Public keys loaded as trusted wrapping keys, by `CKA_ID`.
    trusted: Mutex<HashMap<Vec<u8>, PKey<Public>>>,
    /// Real keys behind `TRANSPORT_KEK` (RSA) and `TRANSPORT_KEY` (EC P-256), if enabled.
    transport: Option<TransportKeys>,
    /// Number of `rewrap_under_ecdh` calls received.
    rewrap_calls: AtomicUsize,
}

/// Real RSA and EC keys of the fake HSM, for `key_encryption_key_transport_key`.
struct TransportKeys {
    rsa: PKey<Private>,
    ec: PKey<Private>,
}

impl FakeHsm {
    fn new(fail_encrypt: bool) -> Self {
        let plain = |byte| FakeKey {
            bytes: Zeroizing::new(vec![byte; 32]),
            rotate_name: None,
            rotate_generation: None,
            sensitive: false,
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
                sensitive: false,
            },
        );
        keys.insert(
            b"rsa_kek_pk".to_vec(),
            FakeKey {
                bytes: Zeroizing::new(vec![4; 256]),
                rotate_name: None,
                rotate_generation: None,
                sensitive: false,
            },
        );
        // an AES key provisioned outside the KMS: sensitive, only extractable by `C_WrapKey`
        keys.insert(
            b"external_aes".to_vec(),
            FakeKey {
                sensitive: true,
                ..plain(5)
            },
        );
        Self {
            keys,
            fail_encrypt,
            decrypt_calls: AtomicUsize::new(0),
            last_decrypt_len: AtomicUsize::new(0),
            wrap_key_calls: AtomicUsize::new(0),
            trusted: Mutex::new(HashMap::new()),
            transport: None,
            rewrap_calls: AtomicUsize::new(0),
        }
    }

    /// Add the real RSA-2048 key `TRANSPORT_KEK` (and its `_pk`) and EC P-256 key
    /// `TRANSPORT_KEY` (and its `_pk`). The RSA entries of `keys` only carry the metadata: the
    /// fake `decrypt` of the RSA key is not real OAEP, so a call to it fails the unwrap.
    fn with_transport_keys(mut self) -> KResult<Self> {
        let rsa = PKey::from_rsa(Rsa::generate(2048)?)?;
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let ec = PKey::from_ec_key(EcKey::generate(&group)?)?;
        for id in [TRANSPORT_KEK_ID, TRANSPORT_KEK_PK_ID] {
            self.keys.insert(
                id.to_vec(),
                FakeKey {
                    bytes: Zeroizing::new(vec![6; 256]),
                    rotate_name: None,
                    rotate_generation: None,
                    sensitive: false,
                },
            );
        }
        self.transport = Some(TransportKeys { rsa, ec });
        Ok(self)
    }

    /// Real public key material of the transport keys, if `object_id` is one of their `_pk`.
    fn transport_public_key(&self, object_id: &[u8]) -> InterfaceResult<Option<KeyMaterial>> {
        let Some(transport) = &self.transport else {
            return Ok(None);
        };
        let err = |e: openssl::error::ErrorStack| InterfaceError::Default(e.to_string());
        Ok(match object_id {
            TRANSPORT_KEK_PK_ID => {
                let rsa = transport.rsa.rsa().map_err(err)?;
                Some(KeyMaterial::RsaPublicKey(RsaPublicKeyMaterial {
                    modulus: rsa.n().to_vec(),
                    public_exponent: rsa.e().to_vec(),
                }))
            }
            TRANSPORT_KEY_PK_ID => {
                let ec = transport.ec.ec_key().map_err(err)?;
                let mut ctx = BigNumContext::new().map_err(err)?;
                let q = ec
                    .public_key()
                    .to_bytes(ec.group(), PointConversionForm::UNCOMPRESSED, &mut ctx)
                    .map_err(err)?;
                Some(KeyMaterial::EcPublicKey(EcPublicKeyMaterial {
                    curve: EcCurve::P256,
                    q,
                }))
            }
            _ => None,
        })
    }

    /// Load `key` as a trusted wrapping key whose `CKA_ID` is `id`.
    fn trust(&self, id: &[u8], key: PKey<Public>) -> InterfaceResult<()> {
        self.trusted
            .lock()
            .map_err(|e| InterfaceError::Default(e.to_string()))?
            .insert(id.to_vec(), key);
        Ok(())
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
        _id: &'a [u8],
        _algorithm: HsmKeyAlgorithm,
        _key_length_in_bits: usize,
        _sensitive: bool,
        _tags: &'a HashSet<String>,
    ) -> InterfaceResult<()> {
        not_supported()
    }

    async fn create_keypair<'a>(
        &'a self,
        _slot_id: usize,
        _ids: HsmKeyPairIds<'a>,
        _algorithm: HsmKeypairAlgorithm,
        _key_length_in_bits: usize,
        _sensitive: bool,
        _tags: &'a HashSet<String>,
    ) -> InterfaceResult<()> {
        not_supported()
    }

    async fn export(
        &self,
        _slot_id: usize,
        object_id: &[u8],
    ) -> InterfaceResult<Option<HsmObject>> {
        if let Some(material) = self.transport_public_key(object_id)? {
            return Ok(Some(HsmObject::new(
                material,
                String::from_utf8_lossy(object_id).into_owned(),
                HashSet::new(),
            )));
        }
        let Some(key) = self.keys.get(object_id) else {
            return Ok(None);
        };
        if key.sensitive {
            return Err(InterfaceError::Default("sensitive".to_owned()));
        }
        Ok(Some(HsmObject::new(
            KeyMaterial::AesKey(key.bytes.clone()),
            String::from_utf8_lossy(object_id).into_owned(),
            HashSet::new(),
        )))
    }

    async fn delete(&self, _slot_id: usize, _object_id: &[u8]) -> InterfaceResult<()> {
        not_supported()
    }

    async fn find(
        &self,
        _slot_id: usize,
        _object_filter: HsmObjectFilter,
    ) -> InterfaceResult<Vec<Vec<u8>>> {
        Ok(self.keys.keys().cloned().collect())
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
        if self.keys.get(key_id).is_some_and(is_rsa) {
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
        self.decrypt_calls.fetch_add(1, Ordering::SeqCst);
        self.last_decrypt_len.store(data.len(), Ordering::SeqCst);
        if self.keys.get(key_id).is_some_and(is_rsa) {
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
        Ok(self.keys.get(key_id).map(|key| key_type(key_id, key)))
    }

    async fn get_key_metadata(
        &self,
        _slot_id: usize,
        key_id: &[u8],
    ) -> InterfaceResult<Option<KeyMetadata>> {
        Ok(self.keys.get(key_id).map(|key| KeyMetadata {
            key_type: key_type(key_id, key),
            key_length_in_bits: key.bytes.len() * 8,
            sensitive: key.sensitive,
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

    async fn wrap_key(
        &self,
        _slot_id: usize,
        wrapping_key_id: &[u8],
        key_id: &[u8],
        algorithm: KeyWrapAlgorithm,
    ) -> InterfaceResult<Vec<u8>> {
        self.wrap_key_calls.fetch_add(1, Ordering::SeqCst);
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| InterfaceError::Default("fake HSM: no such key".to_owned()))?;
        let unsupported = || InterfaceError::Default("fake HSM: unsupported wrap".to_owned());
        let err = |e: &dyn std::fmt::Display| InterfaceError::Default(e.to_string());
        // an HSM AES key: the inverse of the fake `decrypt`
        if self
            .keys
            .get(wrapping_key_id)
            .is_some_and(|wrapping| !is_rsa(wrapping))
        {
            return match algorithm {
                KeyWrapAlgorithm::AesKeyWrap | KeyWrapAlgorithm::AesKeyWrapPad => {
                    Ok(bitwise_not(&key.bytes))
                }
                _ => Err(unsupported()),
            };
        }
        let trusted = self
            .trusted
            .lock()
            .map_err(|e| InterfaceError::Default(e.to_string()))?;
        let public_key = trusted.get(wrapping_key_id).ok_or_else(|| {
            InterfaceError::Default("fake HSM: not a trusted wrapping key".to_owned())
        })?;
        let oaep = |hash| {
            ckm_rsa_pkcs_oaep_key_wrap(public_key, hash, hash, None, &key.bytes)
                .map_err(|e| err(&e))
        };
        let rsa_aes = |hash| {
            ckm_rsa_aes_key_wrap(&KmsRng::new(), public_key, hash, &key.bytes).map_err(|e| err(&e))
        };
        match algorithm {
            KeyWrapAlgorithm::RsaOaepSha256 => oaep(HashingAlgorithm::SHA256),
            KeyWrapAlgorithm::RsaOaepSha1 => oaep(HashingAlgorithm::SHA1),
            KeyWrapAlgorithm::RsaAesKeyWrapSha256 => rsa_aes(HashingAlgorithm::SHA256),
            KeyWrapAlgorithm::RsaAesKeyWrapSha1 => rsa_aes(HashingAlgorithm::SHA1),
            KeyWrapAlgorithm::AesKeyWrap | KeyWrapAlgorithm::AesKeyWrapPad => Err(unsupported()),
        }
    }

    /// Real `C_UnwrapKey` (RSA-OAEP SHA-256) of the transport value, `CKM_ECDH1_DERIVE` with
    /// `CKD_SHA256_KDF`, and `C_WrapKey` (`CKM_AES_KEY_WRAP`) with the transport keys.
    async fn rewrap_under_ecdh(
        &self,
        _slot_id: usize,
        rsa_key_id: &[u8],
        ec_key_id: &[u8],
        request: EcdhRewrap<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        self.rewrap_calls.fetch_add(1, Ordering::SeqCst);
        let transport = self
            .transport
            .as_ref()
            .filter(|_| rsa_key_id == TRANSPORT_KEK_ID && ec_key_id == TRANSPORT_KEY_ID)
            .ok_or_else(|| InterfaceError::Default("fake HSM: no such keys".to_owned()))?;
        let err = |e: &dyn std::fmt::Display| InterfaceError::Default(e.to_string());
        let value = ckm_rsa_pkcs_oaep_key_unwrap(
            &transport.rsa,
            HashingAlgorithm::SHA256,
            HashingAlgorithm::SHA256,
            None,
            request.wrapped,
        )
        .map_err(|e| err(&e))?;
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|e| err(&e))?;
        let mut ctx = BigNumContext::new().map_err(|e| err(&e))?;
        let point =
            EcPoint::from_bytes(&group, request.peer_point, &mut ctx).map_err(|e| err(&e))?;
        let peer = PKey::from_ec_key(EcKey::from_public_key(&group, &point).map_err(|e| err(&e))?)
            .map_err(|e| err(&e))?;
        let mut deriver = Deriver::new(&transport.ec).map_err(|e| err(&e))?;
        deriver.set_peer(&peer).map_err(|e| err(&e))?;
        let shared_secret = deriver.derive_to_vec().map_err(|e| err(&e))?;
        let key = x963_kdf_sha256(&shared_secret, request.shared_info, 32).map_err(|e| err(&e))?;
        rfc3394_wrap(&value, &key).map_err(|e| err(&e))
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
    Ok(kms_with_fake_hsm_handle(conf, fail_encrypt).await?.0)
}

/// Like [`kms_with_fake_hsm_conf_and_encrypt_failure`], also returning the fake HSM to read its
/// call counters.
async fn kms_with_fake_hsm_handle(
    conf: ClapConfig,
    fail_encrypt: bool,
) -> KResult<(Arc<KMS>, Arc<FakeHsm>)> {
    kms_with_given_fake_hsm(conf, FakeHsm::new(fail_encrypt)).await
}

/// KMS built from `conf` with `hsm` mounted on the `hsm` prefix.
async fn kms_with_given_fake_hsm(
    conf: ClapConfig,
    hsm: FakeHsm,
) -> KResult<(Arc<KMS>, Arc<FakeHsm>)> {
    let kms = Box::pin(test_kms_with_config(conf)).await?;
    let hsm = Arc::new(hsm);
    let store = HsmStore::new(hsm.clone(), &[ADMIN.to_owned()], kms.vendor_id(), "hsm");
    kms.database
        .register_objects_store("hsm", Arc::new(store.clone()))
        .await;
    kms.register_crypto_oracle("hsm", Box::new(store)).await;
    Ok((kms, hsm))
}

#[tokio::test]
async fn unsupported_hsm_gcm_probe_blocks_startup() -> KResult<()> {
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(HSM_KEK.to_owned());
    let kms = kms_with_fake_hsm_conf_and_encrypt_failure(conf, true).await?;

    assert!(ensure_kek_wrapping(&kms).await.is_err());
    Ok(())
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

/// The wrapped key bytes of `key_block`.
fn wrapped_block(key_block: &KeyBlock) -> KResult<&[u8]> {
    match &key_block.key_value {
        Some(KeyValue::ByteString(bytes)) => Ok(bytes),
        _ => Err(KmsError::ServerError(
            "the key is not a wrapped byte string".to_owned(),
        )),
    }
}

/// Server config: HSM RSA KEK wrapping with `rsa-aes-key-wrap`.
fn rsa_aes_key_wrap_conf(disable_unwrapped_cache: bool) -> ClapConfig {
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(HSM_RSA_KEK.to_owned());
    conf.key_encryption_key_wrapping_algorithm = Some("rsa-aes-key-wrap".to_owned());
    conf.db.disable_unwrapped_cache = disable_unwrapped_cache;
    conf
}

/// `Create` a 256-bit AES key with a generated UID, as `user`.
async fn create_aes_key(kms: &KMS, user: &str) -> KResult<String> {
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    Ok(kms
        .create(request, &UserId::from(user))
        .await?
        .unique_identifier
        .to_string())
}

/// `rsa-aes-key-wrap`: whatever the size of the wrapped object, the HSM receives only the
/// 32-byte ephemeral AES key, never the AES key itself, at creation and at `ReKey`.
#[tokio::test]
async fn test_hsm_rsa_aes_key_wrap_never_sends_the_key_to_the_hsm() -> KResult<()> {
    let kms = kms_with_fake_hsm_conf(rsa_aes_key_wrap_conf(true)).await?;
    let uid = create_aes_key(&kms, OUTSIDER).await?;
    let rekeyed = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                ..ReKey::default()
            },
            &UserId::from(OUTSIDER),
        )
        .await?
        .unique_identifier
        .to_string();
    for uid in [&uid, &rekeyed] {
        let stored = kms
            .database
            .retrieve_object_arc(uid)
            .await?
            .ok_or_else(|| KmsError::ItemNotFound(uid.clone()))?;
        let key_block = stored.object().key_block()?;
        let padding = key_block
            .key_wrapping_data
            .as_ref()
            .and_then(|data| data.encryption_key_information.as_ref())
            .and_then(|info| info.cryptographic_parameters.as_ref())
            .and_then(|parameters| parameters.padding_method);
        assert_eq!(padding, Some(PaddingMethod::None), "{uid}");
        // the fake RSA block is `len ‖ !data`: 32 bytes reached the HSM, not the TTLV key
        assert_eq!(wrapped_block(key_block)?.first(), Some(&32), "{uid}");
        // the unwrapped cache is disabled: this unwraps the stored key with the HSM
        assert_eq!(export_unwrapped_bytes(&kms, OUTSIDER, uid).await?.len(), 32);
    }
    // the replacement key is Active
    encrypt(&kms, OUTSIDER, &rekeyed).await?;
    Ok(())
}

/// A KEK-wrapped key can be exported wrapped by a partner's RSA public key (with
/// `default_unwrap_type` removing the KEK layer first), and the partner recovers the same key.
#[tokio::test]
async fn test_kek_wrapped_key_exports_under_a_partner_public_key() -> KResult<()> {
    let mut conf = rsa_aes_key_wrap_conf(true);
    conf.default_unwrap_type = Some(vec!["SymmetricKey".to_owned()]);
    let kms = kms_with_fake_hsm_conf(conf).await?;
    let uid = create_aes_key(&kms, OUTSIDER).await?;
    let request =
        create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?;
    let partner_pk = kms
        .create_key_pair(request, &UserId::from(OUTSIDER))
        .await?
        .public_key_unique_identifier
        .to_string();

    let export = Export {
        unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
        key_wrapping_specification: Some(KeyWrappingSpecification {
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: UniqueIdentifier::TextString(partner_pk.clone()),
                cryptographic_parameters: Some(CryptographicParameters {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                    padding_method: Some(PaddingMethod::OAEP),
                    hashing_algorithm: Some(HashingAlgorithm::SHA256),
                    ..CryptographicParameters::default()
                }),
            }),
            encoding_option: Some(EncodingOption::NoEncoding),
            ..KeyWrappingSpecification::default()
        }),
        ..Export::default()
    };
    let exported = kms.export(export, &UserId::from(OUTSIDER)).await?.object;
    let key_block = exported.key_block()?;
    let wrapping_uid = key_block
        .key_wrapping_data
        .as_ref()
        .and_then(|data| data.encryption_key_information.as_ref())
        .and_then(|info| info.unique_identifier.as_str());
    assert_eq!(wrapping_uid, Some(partner_pk.as_str()));
    assert_eq!(wrapped_block(key_block)?.len(), 256);

    let imported = import_unwrapped(&kms, OUTSIDER, exported).await?;
    assert_eq!(
        export_unwrapped_bytes(&kms, OUTSIDER, &imported).await?,
        export_unwrapped_bytes(&kms, OUTSIDER, &uid).await?
    );
    Ok(())
}

/// With the unwrapped cache, only the first use after creation may reach the HSM.
#[tokio::test]
async fn test_unwrapped_cache_avoids_hsm_round_trips() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(rsa_aes_key_wrap_conf(false), false).await?;
    let uid = create_aes_key(&kms, OUTSIDER).await?;
    encrypt(&kms, OUTSIDER, &uid).await?;
    let after_first = hsm.decrypt_calls.load(Ordering::SeqCst);
    assert!(
        after_first <= 1,
        "{after_first} HSM decrypts for one encrypt"
    );
    encrypt(&kms, OUTSIDER, &uid).await?;
    encrypt(&kms, OUTSIDER, &uid).await?;
    assert_eq!(hsm.decrypt_calls.load(Ordering::SeqCst), after_first);
    Ok(())
}

/// The stored wrapped bytes of `uid`.
async fn stored_wrapped(kms: &KMS, uid: &str) -> KResult<Vec<u8>> {
    let owm = kms
        .database
        .retrieve_object_arc(uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.to_owned()))?;
    Ok(wrapped_block(owm.object().key_block()?)?.to_vec())
}

/// Padding of the stored key wrapping data of `uid`.
async fn stored_padding(kms: &KMS, uid: &str) -> KResult<Option<PaddingMethod>> {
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
        .and_then(|info| info.cryptographic_parameters.as_ref())
        .and_then(|parameters| parameters.padding_method))
}

/// Switching an HSM RSA KEK from `rsa-oaep` to `rsa-aes-key-wrap`: the next start re-wraps the
/// plain RSA-OAEP rows once (same key bytes, padding `None`), later starts skip the scan, and
/// switching back clears the marker.
#[tokio::test]
async fn test_rsa_aes_key_wrap_rewraps_plain_oaep_rows_once() -> KResult<()> {
    let sqlite_path = get_tmp_sqlite_path();
    let conf = |algorithm: &str| {
        let mut conf = rsa_aes_key_wrap_conf(true);
        conf.key_encryption_key_wrapping_algorithm = Some(algorithm.to_owned());
        conf.db.sqlite_path = sqlite_path.clone();
        conf
    };
    let (kms, _) = kms_with_fake_hsm_handle(conf("rsa-oaep"), false).await?;
    let uid = create_aes_key(&kms, OUTSIDER).await?;
    assert_ne!(
        stored_padding(&kms, &uid).await?,
        Some(PaddingMethod::None),
        "plain RSA-OAEP before"
    );
    let clear_key = export_unwrapped_bytes(&kms, OUTSIDER, &uid).await?;
    rewrap_with_rsa_aes_key_wrap(&kms).await?;
    assert_eq!(
        kms.database
            .get_parameter(KEK_RSA_AES_REWRAPPED_PARAM)
            .await?,
        None
    );
    drop(kms);

    let (kms, hsm) = kms_with_fake_hsm_handle(conf("rsa-aes-key-wrap"), false).await?;
    rewrap_with_rsa_aes_key_wrap(&kms).await?;
    assert_eq!(stored_padding(&kms, &uid).await?, Some(PaddingMethod::None));
    assert!(stored_wrapped(&kms, &uid).await?.len() > 256, "c ‖ wk");
    assert_eq!(
        export_unwrapped_bytes(&kms, OUTSIDER, &uid).await?,
        clear_key
    );
    assert_eq!(
        kms.database
            .get_parameter(KEK_RSA_AES_REWRAPPED_PARAM)
            .await?
            .as_deref(),
        Some(HSM_RSA_KEK)
    );
    let decrypts = hsm.decrypt_calls.load(Ordering::SeqCst);
    rewrap_with_rsa_aes_key_wrap(&kms).await?;
    assert_eq!(
        hsm.decrypt_calls.load(Ordering::SeqCst),
        decrypts,
        "the marker skips the scan"
    );
    drop(kms);

    let (kms, _) = kms_with_fake_hsm_handle(conf("rsa-oaep"), false).await?;
    rewrap_with_rsa_aes_key_wrap(&kms).await?;
    assert_eq!(
        kms.database
            .get_parameter(KEK_RSA_AES_REWRAPPED_PARAM)
            .await?
            .as_deref(),
        Some(""),
        "switching back clears the marker"
    );
    Ok(())
}

/// Standard KMIP (2.1 §4.48, §4.51): Rotate Automatic and Rotate Interval are set by the client
/// at `Create`. The server keeps them and the rotation scheduler picks the key up.
#[tokio::test]
async fn test_create_with_rotation_attributes_enrolls_the_key_in_auto_rotation() -> KResult<()> {
    let kms = kms_with_fake_hsm_conf(rsa_aes_key_wrap_conf(false)).await?;
    let mut request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    request.attributes.rotate_automatic = Some(true);
    request.attributes.rotate_interval = Some(3600);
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
    assert_eq!(stored.attributes().rotate_automatic, Some(true));
    assert_eq!(stored.attributes().rotate_interval, Some(3600));
    let later = time::OffsetDateTime::now_utc() + time::Duration::hours(2);
    let due = kms.database.find_due_for_rotation(later).await?;
    assert!(due.iter().any(|(due_uid, _)| *due_uid == uid), "{due:?}");
    Ok(())
}

/// HSM RSA KEK with `rsa-aes-key-wrap`. `Create` and `ReKey` generate the
/// AES key, store it as `c ‖ wk` (`c` the RSA block holding the 32-byte transport value T, `wk`
/// the AES-KWP wrapped key) and cache the clear key, so neither reaches the HSM again. The old
/// version becomes `Deactivated` and still decrypts. A cache miss costs one `C_Decrypt` of `c`.
#[tokio::test]
async fn test_kek_creation_rotation_and_cache_miss() -> KResult<()> {
    const DATA: &[u8] = b"kek wrap test";
    let sqlite_path = get_tmp_sqlite_path();
    let conf = || {
        let mut conf = rsa_aes_key_wrap_conf(false);
        conf.db.sqlite_path = sqlite_path.clone();
        conf
    };
    let calls = |hsm: &FakeHsm| hsm.decrypt_calls.load(Ordering::SeqCst);
    let (kms, hsm) = kms_with_fake_hsm_handle(conf(), false).await?;

    // creation
    let uid = create_aes_key(&kms, OUTSIDER).await?;
    let stored = stored_wrapped(&kms, &uid).await?;
    assert_eq!(stored.first(), Some(&32), "T is 32 bytes");
    let wk_len = stored.len() - 256;
    assert!(wk_len > 32 && wk_len % 8 == 0, "wk is {wk_len} bytes");
    let ciphertext = symmetric_encrypt(&uid, OUTSIDER, &kms, DATA).await?;
    let clear_key = export_unwrapped_bytes(&kms, OUTSIDER, &uid).await?;
    assert!(
        !stored.windows(clear_key.len()).any(|w| w == clear_key),
        "the clear AES key is in the stored value"
    );
    assert_eq!(calls(&hsm), 0, "the cache is filled at creation");

    // rotation
    let new_uid = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                ..ReKey::default()
            },
            &UserId::from(OUTSIDER),
        )
        .await?
        .unique_identifier
        .to_string();
    let new_stored = stored_wrapped(&kms, &new_uid).await?;
    assert_eq!(new_stored.first(), Some(&32));
    assert_ne!(new_stored[1..33], stored[1..33], "T2 is a fresh draw");
    symmetric_encrypt(&new_uid, OUTSIDER, &kms, DATA).await?;
    assert_eq!(
        symmetric_decrypt(&uid, OUTSIDER, &kms, &ciphertext).await?,
        DATA
    );
    assert_eq!(calls(&hsm), 0, "the cache is filled at rotation");
    let old = kms
        .database
        .retrieve_object_arc(&uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.clone()))?;
    assert_eq!(old.state(), State::Deactivated);

    // cache miss after a restart: one C_Decrypt of c alone, then served from the cache
    drop(kms);
    let (kms, hsm) = kms_with_fake_hsm_handle(conf(), false).await?;
    for _ in 0..2 {
        assert_eq!(
            symmetric_decrypt(&uid, OUTSIDER, &kms, &ciphertext).await?,
            DATA
        );
    }
    assert_eq!(calls(&hsm), 1);
    assert_eq!(hsm.last_decrypt_len.load(Ordering::SeqCst), 256);
    Ok(())
}

/// `key_encryption_key_transport_key`: the server RSA-OAEP encrypts the transport value itself
/// (the stored block opens with the real KEK private key, which the fake `encrypt` would not
/// produce), and every unwrap gets it back through `rewrap_under_ecdh`, never through `decrypt`.
#[tokio::test]
async fn test_kek_transport_key_keeps_the_transport_value_off_the_hsm_channel() -> KResult<()> {
    let mut conf = rsa_aes_key_wrap_conf(true);
    conf.key_encryption_key = Some(TRANSPORT_KEK.to_owned());
    conf.key_encryption_key_transport_key = Some(TRANSPORT_KEY.to_owned());
    let (kms, hsm) =
        kms_with_given_fake_hsm(conf, FakeHsm::new(false).with_transport_keys()?).await?;
    let transport_rsa = &hsm
        .transport
        .as_ref()
        .ok_or_else(|| KmsError::ServerError("transport keys".to_owned()))?
        .rsa;

    // the startup probe makes one transport round trip
    ensure_kek_wrapping(&kms).await?;
    assert_eq!(hsm.rewrap_calls.load(Ordering::SeqCst), 1);
    let uid = create_aes_key(&kms, OUTSIDER).await?;
    let rekeyed = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(uid.clone())),
                ..ReKey::default()
            },
            &UserId::from(OUTSIDER),
        )
        .await?
        .unique_identifier
        .to_string();
    for uid in [&uid, &rekeyed] {
        let stored = stored_wrapped(&kms, uid).await?;
        let c = stored
            .get(..256)
            .ok_or_else(|| KmsError::ServerError("stored value too short".to_owned()))?;
        let transport_value = ckm_rsa_pkcs_oaep_key_unwrap(
            transport_rsa,
            HashingAlgorithm::SHA256,
            HashingAlgorithm::SHA256,
            None,
            c,
        )?;
        assert_eq!(transport_value.len(), 32, "{uid}");
    }
    // the unwrapped cache is disabled: each use unwraps through the HSM
    assert_eq!(
        export_unwrapped_bytes(&kms, OUTSIDER, &uid).await?.len(),
        32
    );
    encrypt(&kms, OUTSIDER, &rekeyed).await?;
    assert!(hsm.rewrap_calls.load(Ordering::SeqCst) >= 2);
    assert_eq!(hsm.decrypt_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

/// A transport key the HSM cannot use (here: absent) fails closed: the startup probe refuses to
/// start, and an unwrap errors instead of falling back to a plain `decrypt` of the transport value.
#[tokio::test]
async fn test_kek_transport_key_failure_does_not_fall_back_to_decrypt() -> KResult<()> {
    let mut conf = rsa_aes_key_wrap_conf(true);
    conf.key_encryption_key = Some(TRANSPORT_KEK.to_owned());
    conf.key_encryption_key_transport_key = Some("hsm::0::missing_transport".to_owned());
    let (kms, hsm) =
        kms_with_given_fake_hsm(conf, FakeHsm::new(false).with_transport_keys()?).await?;
    let refused = ensure_kek_wrapping(&kms).await;
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.to_string().contains("key_encryption_key_transport_key")),
        "{refused:?}"
    );
    // the wrap side needs only the KEK public key; the unwrap side must fail closed
    let uid = create_aes_key(&kms, OUTSIDER).await?;
    let unwrap_error = encrypt(&kms, OUTSIDER, &uid).await.unwrap_err();
    assert!(
        unwrap_error.to_string().contains("missing_transport"),
        "the transport path must be the one failing: {unwrap_error}"
    );
    assert_eq!(hsm.decrypt_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

/// The sensitive HSM AES key provisioned outside the KMS.
const EXTERNAL_AES: &str = "hsm::0::external_aes";

/// `Export` the HSM key `EXTERNAL_AES` as `user`, wrapped by `wrapping_uid`, with the TTLV encoding
/// `ckms` asks for by default.
async fn export_external_aes_under(
    kms: &KMS,
    user: &str,
    wrapping_uid: &str,
    cryptographic_parameters: Option<CryptographicParameters>,
) -> KResult<Object> {
    let export = Export {
        unique_identifier: Some(UniqueIdentifier::TextString(EXTERNAL_AES.to_owned())),
        key_wrapping_specification: Some(KeyWrappingSpecification {
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: UniqueIdentifier::TextString(wrapping_uid.to_owned()),
                cryptographic_parameters,
            }),
            encoding_option: Some(EncodingOption::TTLVEncoding),
            ..KeyWrappingSpecification::default()
        }),
        ..Export::default()
    };
    Ok(kms.export(export, &UserId::from(user)).await?.object)
}

/// A sensitive HSM key leaves the HSM through `C_WrapKey` under the HSM copy of a KMS public
/// key; imported, it stays wrapped in the database and is served from the unwrapped cache.
#[tokio::test]
async fn test_sensitive_hsm_key_exports_under_trusted_copy_and_is_cached() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(rsa_aes_key_wrap_conf(false), false).await?;
    let request = create_rsa_key_pair_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString("test_trusted_copy".to_owned())),
        EMPTY_TAGS,
        2048,
        false,
        None,
    )?;
    let pk = kms
        .create_key_pair(request, &UserId::from(ADMIN))
        .await?
        .public_key_unique_identifier
        .to_string();
    // the public key is loaded in the HSM as a trusted key
    hsm.trust(
        pk.as_bytes(),
        kmip_public_key_to_openssl(&export_unwrapped(&kms, ADMIN, &pk).await?)?,
    )?;

    // the HSM wraps; nothing in clear reaches the KMS
    let wrapped = export_external_aes_under(&kms, ADMIN, &pk, None).await?;
    let key_block = wrapped.key_block()?;
    let key_wrapping_data = key_block
        .key_wrapping_data
        .as_ref()
        .ok_or_else(|| KmsError::ServerError("the exported key is not wrapped".to_owned()))?;
    let information = key_wrapping_data
        .encryption_key_information
        .as_ref()
        .ok_or_else(|| KmsError::ServerError("no wrapping key information".to_owned()))?;
    assert_eq!(information.unique_identifier.as_str(), Some(pk.as_str()));
    assert_eq!(
        information
            .cryptographic_parameters
            .as_ref()
            .and_then(|p| p.padding_method),
        Some(PaddingMethod::OAEP)
    );
    assert_eq!(
        key_wrapping_data.encoding_option,
        Some(EncodingOption::NoEncoding)
    );
    assert_eq!(wrapped_block(key_block)?.len(), 256);
    assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), 1);

    // stored as is: wrapped by the public key, neither in clear nor re-wrapped by the KEK
    let import = Import {
        unique_identifier: UniqueIdentifier::TextString("test-aes-v1".to_owned()),
        object_type: ObjectType::SymmetricKey,
        replace_existing: None,
        key_wrap_type: None,
        attributes: Attributes {
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            // what `ckms sym keys import` does: the imported key is Active
            activation_date: Some(
                cosmian_kms_server_database::reexport::cosmian_kmip::time_normalize()?,
            ),
            ..Attributes::default()
        },
        object: wrapped,
    };
    kms.import(import, &UserId::from(ADMIN)).await?;
    assert!(is_stored_wrapped_by(&kms, "test-aes-v1", &pk).await?);
    assert_eq!(
        export_unwrapped_bytes(&kms, ADMIN, "test-aes-v1").await?,
        vec![5_u8; 32]
    );

    // operations are served from the unwrapped cache: no more HSM round trips
    encrypt(&kms, ADMIN, "test-aes-v1").await?;
    let decrypts = hsm.decrypt_calls.load(Ordering::SeqCst);
    encrypt(&kms, ADMIN, "test-aes-v1").await?;
    encrypt(&kms, ADMIN, "test-aes-v1").await?;
    assert_eq!(hsm.decrypt_calls.load(Ordering::SeqCst), decrypts);
    assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

/// Export of a sensitive HSM key is refused unless it is wrapped by a KMS RSA public key or an
/// HSM AES or RSA public key, with a mechanism `C_WrapKey` offers, for a user allowed to export it.
#[tokio::test]
async fn test_sensitive_hsm_key_export_refusals() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(rsa_aes_key_wrap_conf(false), false).await?;
    let request =
        create_rsa_key_pair_request(VENDOR_ID_COSMIAN, None, EMPTY_TAGS, 2048, false, None)?;
    let pk = kms
        .create_key_pair(request, &UserId::from(ADMIN))
        .await?
        .public_key_unique_identifier
        .to_string();
    hsm.trust(
        pk.as_bytes(),
        kmip_public_key_to_openssl(&export_unwrapped(&kms, ADMIN, &pk).await?)?,
    )?;

    let refused = export_external_aes_under(&kms, ADMIN, HSM_RSA_KEK, None)
        .await
        .expect_err("an HSM private key cannot wrap a sensitive HSM key");
    assert!(
        refused
            .to_string()
            .contains("must be an AES key or an RSA public key"),
        "{refused}"
    );

    let gcm = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        block_cipher_mode: Some(BlockCipherMode::GCM),
        ..CryptographicParameters::default()
    };
    let refused = export_external_aes_under(&kms, ADMIN, HSM_KEY, Some(gcm))
        .await
        .expect_err("C_WrapKey does not wrap with AES-GCM");
    assert!(
        refused
            .to_string()
            .contains("supports NISTKeyWrap or AESKeyWrapPadding"),
        "{refused}"
    );

    // OUTSIDER may wrap with `pk`, but has no right on the HSM key: only that refuses it
    grant(&kms, &pk, OUTSIDER, KmipOperation::Get).await?;
    let refused = export_external_aes_under(&kms, OUTSIDER, &pk, None)
        .await
        .expect_err("an ungranted user must not export an HSM key");
    assert!(!refused.to_string().contains(&pk), "{refused}");
    assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

/// The mechanism is the requested one: `CKM_RSA_AES_KEY_WRAP` (RSA with padding None) gives the
/// RSA block followed by the AES-KWP wrapped key.
#[tokio::test]
async fn test_sensitive_hsm_key_exports_with_rsa_aes_key_wrap() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(rsa_aes_key_wrap_conf(false), false).await?;
    let request = create_rsa_key_pair_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString("test_rsa_aes_pk".to_owned())),
        EMPTY_TAGS,
        2048,
        false,
        None,
    )?;
    let pk = kms
        .create_key_pair(request, &UserId::from(ADMIN))
        .await?
        .public_key_unique_identifier
        .to_string();
    hsm.trust(
        pk.as_bytes(),
        kmip_public_key_to_openssl(&export_unwrapped(&kms, ADMIN, &pk).await?)?,
    )?;

    let rsa_aes_key_wrap = CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
        padding_method: Some(PaddingMethod::None),
        hashing_algorithm: Some(HashingAlgorithm::SHA256),
        ..CryptographicParameters::default()
    };
    let wrapped = export_external_aes_under(&kms, ADMIN, &pk, Some(rsa_aes_key_wrap)).await?;
    let key_block = wrapped.key_block()?;
    let padding = key_block
        .key_wrapping_data
        .as_ref()
        .and_then(|data| data.encryption_key_information.as_ref())
        .and_then(|information| information.cryptographic_parameters.as_ref())
        .and_then(|parameters| parameters.padding_method);
    assert_eq!(padding, Some(PaddingMethod::None));
    // RSA-2048 block, then the 32-byte key KWP-wrapped
    assert_eq!(wrapped_block(key_block)?.len(), 256 + 40);

    import_active_aes(&kms, "test-aes-rsa-aes", wrapped).await?;
    assert_eq!(
        export_unwrapped_bytes(&kms, ADMIN, "test-aes-rsa-aes").await?,
        vec![5_u8; 32]
    );
    Ok(())
}

/// An HSM AES key of the same slot wraps a sensitive HSM key, with AES-KWP by default; the user
/// needs the `Encrypt` right on the wrapping key.
#[tokio::test]
async fn test_sensitive_hsm_key_exports_under_hsm_aes_key() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(rsa_aes_key_wrap_conf(false), false).await?;

    let wrapped = export_external_aes_under(&kms, ADMIN, HSM_KEY, None).await?;
    let key_block = wrapped.key_block()?;
    let information = key_block
        .key_wrapping_data
        .as_ref()
        .and_then(|data| data.encryption_key_information.as_ref())
        .ok_or_else(|| KmsError::ServerError("the exported key is not wrapped".to_owned()))?;
    assert_eq!(information.unique_identifier.as_str(), Some(HSM_KEY));
    assert_eq!(
        information
            .cryptographic_parameters
            .as_ref()
            .and_then(|p| p.block_cipher_mode),
        Some(BlockCipherMode::AESKeyWrapPadding)
    );
    assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), 1);

    import_active_aes(&kms, "test-aes-hsm-wrapped", wrapped).await?;
    assert_eq!(
        export_unwrapped_bytes(&kms, ADMIN, "test-aes-hsm-wrapped").await?,
        vec![5_u8; 32]
    );

    // OUTSIDER may read the sensitive key but has no right on the wrapping key
    grant(&kms, EXTERNAL_AES, OUTSIDER, KmipOperation::Get).await?;
    let refused = export_external_aes_under(&kms, OUTSIDER, HSM_KEY, None)
        .await
        .expect_err("an ungranted user must not wrap with an HSM key");
    assert!(
        refused.to_string().contains("permission to wrap"),
        "{refused}"
    );
    assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

/// Import `wrapped` as the Active key `uid`, as `ckms sym keys import` does.
async fn import_active_aes(kms: &KMS, uid: &str, wrapped: Object) -> KResult<()> {
    let import = Import {
        unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
        object_type: ObjectType::SymmetricKey,
        replace_existing: None,
        key_wrap_type: None,
        attributes: Attributes {
            cryptographic_usage_mask: Some(
                CryptographicUsageMask::Encrypt | CryptographicUsageMask::Decrypt,
            ),
            activation_date: Some(
                cosmian_kms_server_database::reexport::cosmian_kmip::time_normalize()?,
            ),
            ..Attributes::default()
        },
        object: wrapped,
    };
    kms.import(import, &UserId::from(ADMIN)).await?;
    Ok(())
}
