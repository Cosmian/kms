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
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use cosmian_kms_access::access::Access;
use cosmian_kms_interfaces::{
    CryptoAlgorithm, EcCurve, EcPublicKeyMaterial, EcdhRewrap, EncryptedContent, HSM,
    HsmKeyAlgorithm, HsmKeyPairIds, HsmKeypairAlgorithm, HsmObject, HsmObjectFilter, HsmStore,
    InterfaceError, InterfaceResult, KeyMaterial, KeyMetadata, KeyProvenance, KeyType,
    KeyUsageFlags, KeyWrapAlgorithm, RsaOaepRewrap, SigningAlgorithm, SigningKeyMetadata,
    Sp800108Derivation,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{
            BlockCipherMode, CertificateType, CryptographicUsageMask, ErrorReason,
            HashingAlgorithm, KeyWrapType, PaddingMethod, RevocationReason, RevocationReasonCode,
            SecretDataType, State,
        },
        kmip_2_1::{
            KmipOperation,
            extra::{
                sp800_108::{VENDOR_ATTR_DERIVATION_COUNTER, VENDOR_ATTR_HSM_BOUND},
                tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            },
            kmip_attributes::{Attribute, Attributes},
            kmip_data_structures::{
                KeyBlock, KeyMaterial as KmipKeyMaterial, KeyValue, KeyWrappingSpecification,
            },
            kmip_objects::{Certificate, Object, ObjectType, SecretData, SymmetricKey},
            kmip_operations::{
                Certify, Create, Decrypt, DeleteAttribute, Destroy, Encrypt, Export, Get, Import,
                ReKey, ReKeyKeyPair, Register, Revoke, SetAttribute,
            },
            kmip_types::{
                CertificateAttributes, CryptographicAlgorithm, CryptographicParameters,
                EncodingOption, EncryptionKeyInformation, KeyFormatType, Link, LinkType,
                LinkedObjectIdentifier, RecommendedCurve, UniqueIdentifier, VendorAttribute,
                VendorAttributeValue, WrappingMethod,
            },
            requests::{
                EcKeyUsage, create_ec_key_pair_request, create_rsa_key_pair_request,
                symmetric_key_create_request,
            },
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
    pkey::{Id, PKey, Private, Public},
    rsa::Rsa,
    symm::{Cipher, decrypt_aead},
    x509::X509,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    config::ClapConfig,
    core::{
        KMS,
        operations::{
            disable_key::{KeyDisableRequest, set_keys_disabled},
            run_auto_rotation,
        },
        wrapping::{
            KEK_MIGRATED_FROM_PARAM, KEK_ROW_BOUND_PARAM, KEK_RSA_AES_REWRAPPED_PARAM,
            bind_stored_objects, ensure_hsm_transport_key_on, ensure_kek_provenance,
            ensure_kek_wrapping, migrate_from_previous_kek, require_sensitive_bootstrap_kek,
            rewrap_with_rsa_aes_key_wrap, wrap_object,
        },
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::{
        hsm::{
            key_distribution::derive_request,
            symmetric_dek::{symmetric_decrypt, symmetric_encrypt},
        },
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
/// EC P-384 `ecdh-aes-key-wrap` server KEK of the fake HSM (`FakeHsm::with_ecdh_kek`).
const ECDH_KEK: &str = "hsm::0::ecdh_kek";
const ECDH_KEK_ID: &[u8] = b"ecdh_kek";
const ECDH_KEK_PK_ID: &[u8] = b"ecdh_kek_pk";
/// RSA-2048 private key of the fake HSM that decrypts JWE CEKs (`FakeHsm::with_jwe_rsa`).
const JWE_RSA: &str = "hsm::0::jwe_rsa";
const JWE_RSA_ID: &[u8] = b"jwe_rsa";
/// Bare keyset name (= `rotate_name`) of an HSM keyset, and its single member.
const HSM_KEYSET: &str = "hsm::0::keyset";
const HSM_KEYSET_MEMBER: &str = "hsm::0::keyset_g1";

#[derive(Default)]
struct FakeKey {
    bytes: Zeroizing<Vec<u8>>,
    rotate_name: Option<String>,
    rotate_generation: Option<i32>,
    /// A sensitive key cannot be exported: only `C_WrapKey` gets it out.
    sensitive: bool,
    /// `CKA_END_DATE`: a past date makes the key Deactivated.
    end_date: Option<time::Date>,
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
    /// Number of `decrypt` calls received, i.e. KMS to HSM round trips on the unwrap path.
    decrypt_calls: AtomicUsize,
    /// Length of the data given to the last `decrypt` call.
    last_decrypt_len: AtomicUsize,
    /// Number of `wrap_key` (`C_WrapKey`) calls received.
    wrap_key_calls: AtomicUsize,
    /// Public keys loaded as trusted wrapping keys, by `CKA_ID`.
    trusted: Mutex<HashMap<Vec<u8>, PKey<Public>>>,
    /// Real EC P-384 key behind `ECDH_KEK`, if enabled.
    ecdh_kek: Option<PKey<Private>>,
    /// Number of `rewrap_under_ecdh` calls received.
    rewrap_calls: AtomicUsize,
    /// AES keys loaded as trusted wrapping keys, by `CKA_ID`.
    trusted_aes: Mutex<HashMap<Vec<u8>, Zeroizing<Vec<u8>>>>,
    /// Real RSA key behind `JWE_RSA`, if enabled.
    jwe_rsa: Option<PKey<Private>>,
    /// Number of `rewrap_rsa_oaep_under_ecdh` calls received.
    rsa_rewrap_calls: AtomicUsize,
    /// Keys with a non-empty `CKA_UNWRAP_TEMPLATE`: distribution KEKs.
    unwrap_templates: HashSet<Vec<u8>>,
    /// Number of `has_unwrap_template` calls received.
    unwrap_template_calls: AtomicUsize,
    /// `CKA_ID` of every key deleted from the HSM.
    deleted: Mutex<Vec<Vec<u8>>>,
    /// `hsm-bound` key distribution is supported (`FakeHsm::with_distribution`).
    distribution: bool,
    /// The model declares `CKA_DERIVE_TEMPLATE`/`CKA_UNWRAP_TEMPLATE` support, the flag the KMS
    /// gates key distribution on (cleared by `FakeHsm::without_key_templates`).
    key_templates: bool,
    /// Keys whose usage is derive-only (`CKA_DERIVE`).
    derive_only: HashSet<Vec<u8>>,
    /// Every `unwrap_key` (`C_UnwrapKey`) call received.
    unwraps: Mutex<Vec<UnwrapCall>>,
}

/// One `HSM::unwrap_key` call.
struct UnwrapCall {
    key_id: Vec<u8>,
    unwrapping_key_id: Vec<u8>,
    wrapped: Vec<u8>,
    usage: KeyUsageFlags,
}

impl FakeHsm {
    fn new(fail_encrypt: bool) -> Self {
        let plain = |byte| FakeKey {
            bytes: Zeroizing::new(vec![byte; 32]),
            ..Default::default()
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
                ..Default::default()
            },
        );
        keys.insert(
            b"rsa_kek_pk".to_vec(),
            FakeKey {
                bytes: Zeroizing::new(vec![4; 256]),
                ..Default::default()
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
        // sensitive, and refuses `C_WrapKey` too: only the HSM itself can use it
        keys.insert(
            b"non_extractable_aes".to_vec(),
            FakeKey {
                sensitive: true,
                ..plain(6)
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
            decrypt_calls: AtomicUsize::new(0),
            last_decrypt_len: AtomicUsize::new(0),
            wrap_key_calls: AtomicUsize::new(0),
            trusted: Mutex::new(HashMap::new()),
            ecdh_kek: None,
            rewrap_calls: AtomicUsize::new(0),
            trusted_aes: Mutex::new(HashMap::new()),
            jwe_rsa: None,
            rsa_rewrap_calls: AtomicUsize::new(0),
            unwrap_templates: HashSet::new(),
            unwrap_template_calls: AtomicUsize::new(0),
            deleted: Mutex::new(Vec::new()),
            distribution: false,
            key_templates: false,
            derive_only: HashSet::new(),
            unwraps: Mutex::new(Vec::new()),
        }
    }

    fn lock_keys(&self) -> InterfaceResult<MutexGuard<'_, HashMap<Vec<u8>, FakeKey>>> {
        self.keys.lock().map_err(|error| {
            InterfaceError::Default(format!("fake HSM key store lock failed: {error}"))
        })
    }

    /// Key store of a fake HSM still being built: no other reference to it exists yet.
    fn keys_mut(&mut self) -> &mut HashMap<Vec<u8>, FakeKey> {
        self.keys.get_mut().unwrap_or_else(PoisonError::into_inner)
    }

    /// Support `hsm-bound` key distribution: the derive-only master key keyset `MK_KEYSET` with
    /// two generations, the conforming distribution KEKs `kek_s` and `kek_s2` and the
    /// non-conforming `bad_kek`.
    fn with_distribution(mut self) -> Self {
        let plain = |byte, rotate_generation| FakeKey {
            bytes: Zeroizing::new(vec![byte; 32]),
            rotate_name: Some("hsm::0::mk".to_owned()),
            rotate_generation: Some(rotate_generation),
            sensitive: true,
            end_date: None,
        };
        self.keys_mut().insert(b"mk_g1".to_vec(), plain(8, 1));
        self.keys_mut().insert(b"mk_g2".to_vec(), plain(8, 2));
        self.derive_only.insert(b"mk_g1".to_vec());
        self.derive_only.insert(b"mk_g2".to_vec());
        for (id, byte) in [(&b"kek_s"[..], 9), (b"kek_s2", 11), (b"bad_kek", 10)] {
            self.keys_mut().insert(
                id.to_vec(),
                FakeKey {
                    rotate_name: None,
                    rotate_generation: None,
                    sensitive: false,
                    ..plain(byte, 0)
                },
            );
        }
        self.unwrap_templates.insert(b"kek_s".to_vec());
        self.unwrap_templates.insert(b"kek_s2".to_vec());
        self.distribution = true;
        self.key_templates = true;
        self
    }

    /// The keys of [`Self::with_distribution`] on a model that declares no key templates: the KMS
    /// must refuse `hsm-bound` key distribution although every fake HSM operation would succeed.
    fn without_key_templates(mut self) -> Self {
        self.key_templates = false;
        self
    }

    /// Add a fresh EC P-384 key `ECDH_KEK` (and its `_pk`): a new HSM holding "the same UID"
    /// with different key material.
    fn with_ecdh_kek(mut self) -> KResult<Self> {
        let group = EcGroup::from_curve_name(Nid::SECP384R1)?;
        self.ecdh_kek = Some(PKey::from_ec_key(EcKey::generate(&group)?)?);
        Ok(self)
    }

    /// Add an RSA-2048 private key `JWE_RSA` the way a KMS-created sensitive HSM key behaves:
    /// its material is not exportable. The fake `decrypt` on it is a bitwise NOT, so a
    /// `C_Decrypt` of a real OAEP block would not yield the CEK.
    fn with_jwe_rsa(mut self) -> KResult<Self> {
        self.jwe_rsa = Some(PKey::from_rsa(Rsa::generate(2048)?)?);
        self.lock_keys()?.insert(
            JWE_RSA_ID.to_vec(),
            FakeKey {
                bytes: Zeroizing::new(vec![7; 256]),
                rotate_name: None,
                rotate_generation: None,
                sensitive: true,
                end_date: None,
            },
        );
        Ok(self)
    }

    /// Derive-only AES keys that each fail one master key requirement: `mk_expired` (past
    /// `CKA_END_DATE`), `mk_plain` (not sensitive) and `mk_128` (128 bits).
    fn with_flawed_master_keys(mut self) -> Self {
        let derive_only = |len, sensitive, end_date| FakeKey {
            bytes: Zeroizing::new(vec![11; len]),
            sensitive,
            end_date,
            ..FakeKey::default()
        };
        let yesterday = time::OffsetDateTime::now_utc().date() - time::Duration::days(1);
        for (id, key) in [
            (&b"mk_expired"[..], derive_only(32, true, Some(yesterday))),
            (b"mk_plain", derive_only(32, false, None)),
            (b"mk_128", derive_only(16, true, None)),
        ] {
            self.keys_mut().insert(id.to_vec(), key);
            self.derive_only.insert(id.to_vec());
        }
        self
    }

    /// Give the key `id` a `CKA_UNWRAP_TEMPLATE`: it becomes a distribution KEK.
    fn with_unwrap_template(mut self, id: &[u8]) -> Self {
        self.unwrap_templates.insert(id.to_vec());
        self
    }

    /// Real public key material of `ECDH_KEK`, if `object_id` is its `_pk`.
    fn ecdh_kek_public_key(&self, object_id: &[u8]) -> InterfaceResult<Option<KeyMaterial>> {
        let Some(kek) = self
            .ecdh_kek
            .as_ref()
            .filter(|_| object_id == ECDH_KEK_PK_ID)
        else {
            return Ok(None);
        };
        let err = |e: openssl::error::ErrorStack| InterfaceError::Default(e.to_string());
        let ec = kek.ec_key().map_err(err)?;
        let mut ctx = BigNumContext::new().map_err(err)?;
        let q = ec
            .public_key()
            .to_bytes(ec.group(), PointConversionForm::UNCOMPRESSED, &mut ctx)
            .map_err(err)?;
        Ok(Some(KeyMaterial::EcPublicKey(EcPublicKeyMaterial {
            curve: EcCurve::P384,
            q,
        })))
    }

    /// Load `key` as a trusted wrapping key whose `CKA_ID` is `id`.
    fn trust(&self, id: &[u8], key: PKey<Public>) -> InterfaceResult<()> {
        self.trusted
            .lock()
            .map_err(|e| InterfaceError::Default(e.to_string()))?
            .insert(id.to_vec(), key);
        Ok(())
    }

    /// Load the AES key `key` as a trusted wrapping key whose `CKA_ID` is `id`.
    fn trust_aes(&self, id: &[u8], key: &[u8]) -> InterfaceResult<()> {
        self.trusted_aes
            .lock()
            .map_err(|e| InterfaceError::Default(e.to_string()))?
            .insert(id.to_vec(), Zeroizing::new(key.to_vec()));
        Ok(())
    }
}

fn not_supported<T>() -> InterfaceResult<T> {
    Err(InterfaceError::NotSupported("fake HSM".to_owned()))
}

fn bitwise_not(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| !b).collect()
}

/// Real `CKM_ECDH1_DERIVE` with `CKD_SHA256_KDF` of `kek` and `peer_point`.
fn fake_ecdh_derive(
    kek: &PKey<Private>,
    peer_point: &[u8],
    shared_info: &[u8],
) -> InterfaceResult<Zeroizing<Vec<u8>>> {
    let err = |e: &dyn std::fmt::Display| InterfaceError::Default(e.to_string());
    let group = EcGroup::from_curve_name(Nid::SECP384R1).map_err(|e| err(&e))?;
    let mut ctx = BigNumContext::new().map_err(|e| err(&e))?;
    let point = EcPoint::from_bytes(&group, peer_point, &mut ctx).map_err(|e| err(&e))?;
    let peer = PKey::from_ec_key(EcKey::from_public_key(&group, &point).map_err(|e| err(&e))?)
        .map_err(|e| err(&e))?;
    let mut deriver = Deriver::new(kek).map_err(|e| err(&e))?;
    deriver.set_peer(&peer).map_err(|e| err(&e))?;
    let shared_secret = Zeroizing::new(deriver.derive_to_vec().map_err(|e| err(&e))?);
    x963_kdf_sha256(&shared_secret, shared_info, 32).map_err(|e| err(&e))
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
        sensitive: bool,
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
                sensitive,
                end_date: None,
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
        sensitive: bool,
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
            sensitive,
            end_date: None,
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
        if let Some(material) = self.ecdh_kek_public_key(object_id)? {
            return Ok(Some(HsmObject::new(
                material,
                String::from_utf8_lossy(object_id).into_owned(),
                HashSet::new(),
            )));
        }
        let keys = self.lock_keys()?;
        let Some(key) = keys.get(object_id) else {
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

    async fn delete(&self, _slot_id: usize, object_id: &[u8]) -> InterfaceResult<()> {
        self.deleted
            .lock()
            .map_err(|e| InterfaceError::Default(e.to_string()))?
            .push(object_id.to_vec());
        Ok(())
    }

    fn supports_key_templates(&self) -> bool {
        self.key_templates
    }

    async fn supports_sp800_108_counter_kdf(&self, _slot_id: usize) -> InterfaceResult<bool> {
        Ok(self.distribution)
    }

    async fn check_distribution_kek(
        &self,
        _slot_id: usize,
        key_id: &[u8],
        uid: &str,
    ) -> InterfaceResult<()> {
        if !self.distribution {
            return not_supported();
        }
        let violation = match key_id {
            b"kek_s" | b"kek_s2" => return Ok(()),
            b"bad_kek" => "CKA_DECRYPT must be FALSE",
            _ => "CKA_UNWRAP_TEMPLATE must be set",
        };
        Err(InterfaceError::InvalidRequest(format!(
            "distribution KEK {uid} does not meet the requirements: {violation}"
        )))
    }

    /// A deterministic stand-in for `C_DeriveKey` + `C_WrapKey` (AES-KWP adds 8 bytes).
    async fn derive_and_wrap(
        &self,
        _slot_id: usize,
        base_key_id: &[u8],
        wrapping_key_id: &[u8],
        derivation: Sp800108Derivation<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        let mut input = [base_key_id, wrapping_key_id, derivation.label].concat();
        input.extend(derivation.counter.to_be_bytes());
        input.extend(derivation.length_in_bits.to_be_bytes());
        let digest = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), &input)
            .map_err(|e| InterfaceError::Default(e.to_string()))?;
        Ok(digest
            .iter()
            .copied()
            .cycle()
            .take(derivation.length_in_bits / 8 + 8)
            .collect())
    }

    async fn unwrap_key(
        &self,
        _slot_id: usize,
        unwrapping_key_id: &[u8],
        key_id: &[u8],
        wrapped: &[u8],
        usage: KeyUsageFlags,
        _tags: &HashSet<String>,
    ) -> InterfaceResult<()> {
        self.unwraps
            .lock()
            .map_err(|e| InterfaceError::Default(e.to_string()))?
            .push(UnwrapCall {
                key_id: key_id.to_vec(),
                unwrapping_key_id: unwrapping_key_id.to_vec(),
                wrapped: wrapped.to_vec(),
                usage,
            });
        Ok(())
    }

    async fn has_unwrap_template(&self, _slot_id: usize, key_id: &[u8]) -> InterfaceResult<bool> {
        self.unwrap_template_calls.fetch_add(1, Ordering::SeqCst);
        if key_id == b"unreadable_template" {
            return Err(InterfaceError::Default(
                "simulated CKA_UNWRAP_TEMPLATE read failure".to_owned(),
            ));
        }
        Ok(self.unwrap_templates.contains(key_id))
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
        algorithm: CryptoAlgorithm,
        data: &[u8],
    ) -> InterfaceResult<Zeroizing<Vec<u8>>> {
        self.decrypt_calls.fetch_add(1, Ordering::SeqCst);
        self.last_decrypt_len.store(data.len(), Ordering::SeqCst);
        if key_id == JWE_RSA_ID
            && let Some(rsa) = &self.jwe_rsa
        {
            // real RSA-OAEP `C_Decrypt`: the classic AES KEK setup releases the JWE CEK in clear
            let hash = if matches!(algorithm, CryptoAlgorithm::RsaOaepSha1) {
                HashingAlgorithm::SHA1
            } else {
                HashingAlgorithm::SHA256
            };
            let cek = ckm_rsa_pkcs_oaep_key_unwrap(rsa, hash, hash, None, data)
                .map_err(|e| InterfaceError::Default(e.to_string()))?;
            return Ok(Zeroizing::new(cek.to_vec()));
        }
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
        if self.ecdh_kek.is_some() && key_id == ECDH_KEK_ID {
            return Ok(Some(KeyType::EcPrivateKey));
        }
        let trusted_key = self
            .trusted
            .lock()
            .map_err(|e| InterfaceError::Default(e.to_string()))?
            .get(key_id)
            .map(|public_key| match public_key.id() {
                Id::EC => KeyType::EcPublicKey,
                _ => KeyType::RsaPublicKey,
            });
        if trusted_key.is_some() {
            return Ok(trusted_key);
        }
        if self
            .trusted_aes
            .lock()
            .map_err(|e| InterfaceError::Default(e.to_string()))?
            .contains_key(key_id)
        {
            return Ok(Some(KeyType::AesKey));
        }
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
        let metadata = |key_type, key_length_in_bits, sensitive, rotate_name, rotate_generation| {
            Some(KeyMetadata {
                rotation_schedule: None,
                key_type,
                key_length_in_bits,
                sensitive,
                id: String::from_utf8_lossy(key_id).into_owned(),
                label: String::new(),
                tags: HashSet::new(),
                curve: None,
                start_date: None,
                end_date: None,
                rotate_name,
                rotate_generation,
                usage: self
                    .derive_only
                    .contains(key_id)
                    .then_some(KeyUsageFlags::DERIVE),
                hss: None,
            })
        };
        if self.ecdh_kek.is_some() && key_id == ECDH_KEK_ID {
            return Ok(metadata(KeyType::EcPrivateKey, 256, true, None, None));
        }
        Ok(self.lock_keys()?.get(key_id).and_then(|key| {
            metadata(
                key_type(key_id, key),
                key.bytes.len() * 8,
                key.sensitive,
                key.rotate_name.clone(),
                key.rotate_generation,
            )
            .map(|meta| KeyMetadata {
                end_date: key.end_date,
                ..meta
            })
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

    async fn set_key_validity_dates(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
        _start: Option<time::Date>,
        _end: Option<time::Date>,
    ) -> InterfaceResult<()> {
        not_supported()
    }

    async fn set_key_rotation_schedule(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
        _schedule: cosmian_kms_interfaces::RotationSchedule,
    ) -> InterfaceResult<()> {
        not_supported()
    }

    fn supports_key_dates(&self) -> bool {
        false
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

    async fn wrap_key(
        &self,
        _slot_id: usize,
        wrapping_key_id: &[u8],
        key_id: &[u8],
        algorithm: KeyWrapAlgorithm,
    ) -> InterfaceResult<Vec<u8>> {
        self.wrap_key_calls.fetch_add(1, Ordering::SeqCst);
        let keys = self.lock_keys()?;
        if key_id == b"non_extractable_aes" {
            return Err(InterfaceError::Sensitive("not extractable".to_owned()));
        }
        let key = keys
            .get(key_id)
            .ok_or_else(|| InterfaceError::Default("fake HSM: no such key".to_owned()))?;
        let unsupported = || InterfaceError::Default("fake HSM: unsupported wrap".to_owned());
        let err = |e: &dyn std::fmt::Display| InterfaceError::Default(e.to_string());
        let trusted_aes = self
            .trusted_aes
            .lock()
            .map_err(|e| InterfaceError::Default(e.to_string()))?
            .get(wrapping_key_id)
            .cloned();
        if let Some(kek) = trusted_aes {
            return match algorithm {
                KeyWrapAlgorithm::AesKeyWrap => rfc3394_wrap(&key.bytes, &kek).map_err(|e| err(&e)),
                KeyWrapAlgorithm::AesKeyWrapPad => {
                    rfc5649_wrap(&key.bytes, &kek).map_err(|e| err(&e))
                }
                _ => Err(unsupported()),
            };
        }
        // an HSM AES key: the inverse of the fake `decrypt`
        if keys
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
        // as `BaseHsm`: a wrapping key absent from the slot is `ItemNotFound`
        let public_key = trusted.get(wrapping_key_id).ok_or_else(|| {
            InterfaceError::ItemNotFound("fake HSM: no such wrapping key".to_owned())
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
            KeyWrapAlgorithm::EcdhAesKeyWrapSha256 => {
                // `CKM_ECDH_AES_KEY_WRAP`: an ephemeral key on the curve of the wrapping key
                let peer_key = public_key.ec_key().map_err(|e| err(&e))?;
                let group = peer_key.group();
                let ephemeral = EcKey::generate(group).map_err(|e| err(&e))?;
                let mut ctx = BigNumContext::new().map_err(|e| err(&e))?;
                let point = ephemeral
                    .public_key()
                    .to_bytes(group, PointConversionForm::UNCOMPRESSED, &mut ctx)
                    .map_err(|e| err(&e))?;
                let ephemeral = PKey::from_ec_key(ephemeral).map_err(|e| err(&e))?;
                let mut deriver = Deriver::new(&ephemeral).map_err(|e| err(&e))?;
                deriver.set_peer(public_key).map_err(|e| err(&e))?;
                let shared_secret = Zeroizing::new(deriver.derive_to_vec().map_err(|e| err(&e))?);
                let k = x963_kdf_sha256(&shared_secret, &[], 32).map_err(|e| err(&e))?;
                let kwp = rfc5649_wrap(&key.bytes, &k).map_err(|e| err(&e))?;
                Ok([point, kwp].concat())
            }
            KeyWrapAlgorithm::AesKeyWrap | KeyWrapAlgorithm::AesKeyWrapPad => Err(unsupported()),
        }
    }

    /// Real `CKM_ECDH1_DERIVE` with `CKD_SHA256_KDF` of `T_s` and of the wrapping key, then
    /// `C_WrapKey` (`CKM_AES_KEY_WRAP`), with the EC key `ECDH_KEK`.
    async fn rewrap_under_ecdh(
        &self,
        _slot_id: usize,
        ec_key_id: &[u8],
        request: EcdhRewrap<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        self.rewrap_calls.fetch_add(1, Ordering::SeqCst);
        let kek = self
            .ecdh_kek
            .as_ref()
            .filter(|_| ec_key_id == ECDH_KEK_ID)
            .ok_or_else(|| InterfaceError::Default("fake HSM: no such keys".to_owned()))?;
        let err = |e: &dyn std::fmt::Display| InterfaceError::Default(e.to_string());
        let t = fake_ecdh_derive(kek, request.encapsulated_point, request.encapsulation_info)?;
        let k = fake_ecdh_derive(kek, request.peer_point, request.shared_info)?;
        rfc3394_wrap(&t, &k).map_err(|e| err(&e))
    }

    /// Real RSA-OAEP `C_UnwrapKey` with `JWE_RSA`, then `C_WrapKey` (`CKM_AES_KEY_WRAP`) of the
    /// result under a key derived by ECDH with `ECDH_KEK`.
    async fn rewrap_rsa_oaep_under_ecdh(
        &self,
        _slot_id: usize,
        rsa_key_id: &[u8],
        ec_key_id: &[u8],
        request: RsaOaepRewrap<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        let (Some(rsa), Some(kek)) = (
            self.jwe_rsa.as_ref().filter(|_| rsa_key_id == JWE_RSA_ID),
            self.ecdh_kek.as_ref().filter(|_| ec_key_id == ECDH_KEK_ID),
        ) else {
            return Err(InterfaceError::Default("fake HSM: no such keys".to_owned()));
        };
        self.rsa_rewrap_calls.fetch_add(1, Ordering::SeqCst);
        let err = |e: &dyn std::fmt::Display| InterfaceError::Default(e.to_string());
        let hash = if request.oaep_sha256 {
            HashingAlgorithm::SHA256
        } else {
            HashingAlgorithm::SHA1
        };
        let cek = ckm_rsa_pkcs_oaep_key_unwrap(rsa, hash, hash, None, request.wrapped)
            .map_err(|e| err(&e))?;
        let k = fake_ecdh_derive(kek, request.peer_point, request.shared_info)?;
        rfc3394_wrap(&cek, &k).map_err(|e| err(&e))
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
    Box::pin(kms_with_fake_hsm_conf(conf)).await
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
    Ok(kms_with_given_fake_hsm(conf, hsm).await?.0)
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
    let store = HsmStore::new(hsm.clone(), &[ADMIN.to_owned()], kms.vendor_id(), "hsm")
        .with_key_encryption_key(kms.params.key_wrapping_key.as_deref());
    kms.database
        .register_objects_store("hsm", Arc::new(store.clone()))
        .await;
    kms.register_crypto_oracle("hsm", Box::new(store)).await;
    Ok((kms, hsm))
}

/// Kill-switch (#1363): an HSM key cannot store the disable flag, so its admin is refused
/// with `NotSupported`, never silently ignored. A user without rights on the HSM key gets
/// "not found": the HSM check runs only after authorization, so it reveals nothing.
#[tokio::test]
async fn hsm_keys_cannot_be_disabled() -> KResult<()> {
    let kms = kms_with_fake_hsm(false).await?;
    for (user, admin) in [(ADMIN, true), (OUTSIDER, false)] {
        let result = set_keys_disabled(
            &kms,
            KeyDisableRequest {
                unique_identifier: Some(HSM_KEY.to_owned()),
                tags: None,
            },
            true,
            &UserId::from(user),
        )
        .await;
        let expected = if admin {
            matches!(result, Err(KmsError::NotSupported(_)))
        } else {
            matches!(result, Err(KmsError::ItemNotFound(_)))
        };
        assert!(expected, "{user}: {result:?}");
    }
    Ok(())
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

/// Server config: HSM EC KEK wrapping with `ecdh-aes-key-wrap`, without the unwrapped cache.
fn ecdh_kek_conf() -> ClapConfig {
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(ECDH_KEK.to_owned());
    conf.key_encryption_key_wrapping_algorithm = Some("ecdh-aes-key-wrap".to_owned());
    conf.db.disable_unwrapped_cache = true;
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

/// Algorithm of the stored key wrapping data of `uid`.
async fn stored_algorithm(kms: &KMS, uid: &str) -> KResult<Option<CryptographicAlgorithm>> {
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
        .and_then(|parameters| parameters.cryptographic_algorithm))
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

/// The `rsa-aes-key-wrap` re-wrap must not bind a row that carries no row binding: once
/// `kek_row_bound` is set such a row is refused on read, and binding it at startup would make a
/// value copied from elsewhere readable without the operator deleting the marker.
#[tokio::test]
async fn test_rsa_aes_key_wrap_rewrap_leaves_unbound_rows_refused() -> KResult<()> {
    let sqlite_path = get_tmp_sqlite_path();
    let conf = |algorithm: &str| {
        let mut conf = rsa_aes_key_wrap_conf(true);
        conf.key_encryption_key_wrapping_algorithm = Some(algorithm.to_owned());
        conf.db.sqlite_path = sqlite_path.clone();
        conf
    };
    let (kms, _) = kms_with_fake_hsm_handle(conf("rsa-oaep"), false).await?;
    let uid = create_aes_key(&kms, OUTSIDER).await?;

    // rewrite the row the way a release without row binding stored it: plain RSA-OAEP, unbound
    let user = UserId::from(OUTSIDER);
    let owm = kms
        .database
        .retrieve_object(&uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.clone()))?;
    let mut object = kms.get_unwrapped(&uid, owm.object(), &user).await?;
    wrap_object(
        &mut object,
        &KeyWrappingSpecification {
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: UniqueIdentifier::TextString(HSM_RSA_KEK.to_owned()),
                cryptographic_parameters: kms.params.key_wrapping_algorithm.clone(),
            }),
            encoding_option: Some(EncodingOption::NoEncoding),
            ..KeyWrappingSpecification::default()
        },
        &kms,
        &user,
    )
    .await?;
    kms.database
        .update_object(&uid, &object, owm.attributes(), None)
        .await?;
    kms.database
        .set_parameter(KEK_ROW_BOUND_PARAM, HSM_RSA_KEK)
        .await?;
    let refused = export_unwrapped_bytes(&kms, OUTSIDER, &uid)
        .await
        .expect_err("an unbound row is refused");
    assert!(
        refused.to_string().contains("not bound to this row"),
        "{refused}"
    );
    drop(kms);

    let (kms, _) = kms_with_fake_hsm_handle(conf("rsa-aes-key-wrap"), false).await?;
    rewrap_with_rsa_aes_key_wrap(&kms).await?;
    assert_ne!(
        stored_padding(&kms, &uid).await?,
        Some(PaddingMethod::None),
        "the unbound row is left as it was"
    );
    let refused = export_unwrapped_bytes(&kms, OUTSIDER, &uid)
        .await
        .expect_err("the re-wrap must not bind the row");
    assert!(
        refused.to_string().contains("not bound to this row"),
        "{refused}"
    );
    Ok(())
}

/// Server config: the HSM AES `HSM_KEK` wrapping with `aes-gcm`, on the database `sqlite_path`.
fn aes_gcm_kek_conf(sqlite_path: &std::path::Path) -> ClapConfig {
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(HSM_KEK.to_owned());
    conf.key_encryption_key_wrapping_algorithm = Some("aes-gcm".to_owned());
    conf.db.disable_unwrapped_cache = true;
    conf.db.sqlite_path = sqlite_path.to_path_buf();
    conf
}

/// Switching the KEK from the HSM AES `aes-gcm` key to the HSM EC `ecdh-aes-key-wrap` key with
/// `previous_key_encryption_key`: the rows are re-wrapped once under the new KEK and stay
/// readable; later starts skip the scan.
#[tokio::test]
async fn test_kek_migration_from_aes_gcm_to_ecdh_with_previous_setting() -> KResult<()> {
    let sqlite_path = get_tmp_sqlite_path();
    let (kms, _) = kms_with_fake_hsm_handle(aes_gcm_kek_conf(&sqlite_path), false).await?;
    let uid = create_aes_key(&kms, OUTSIDER).await?;
    assert_ne!(
        stored_algorithm(&kms, &uid).await?,
        Some(CryptographicAlgorithm::ECDH)
    );
    let clear = export_unwrapped_bytes(&kms, OUTSIDER, &uid).await?;
    drop(kms);

    let mut conf = ecdh_kek_conf();
    conf.db.sqlite_path = sqlite_path.clone();
    conf.previous_key_encryption_key = Some(HSM_KEK.to_owned());
    let (kms, hsm) = kms_with_given_fake_hsm(conf, FakeHsm::new(false).with_ecdh_kek()?).await?;
    ensure_kek_wrapping(&kms).await?;
    migrate_from_previous_kek(&kms).await?;

    // while the previous KEK is readable by every user, importing a key it wrapped is refused
    let refused = import_as(
        &kms,
        OUTSIDER,
        key_wrapped_by(HSM_KEK, &[0x0F_u8; 32]),
        None,
    )
    .await;
    assert!(
        matches!(refused, Err(KmsError::InvalidRequest(_))),
        "a key wrapped by the previous KEK must not be imported: {refused:?}"
    );

    assert_eq!(
        stored_algorithm(&kms, &uid).await?,
        Some(CryptographicAlgorithm::ECDH)
    );
    assert_eq!(
        kms.database.find_all_wrapped_by(HSM_KEK).await?,
        Vec::<String>::new()
    );
    let owm = kms
        .database
        .retrieve_object_arc(&uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.clone()))?;
    let link = owm
        .attributes()
        .get_link(LinkType::WrappingKeyLink)
        .map(|l| l.to_string());
    assert!(
        link.as_deref().is_some_and(|l| l.starts_with(ECDH_KEK)),
        "{link:?}"
    );
    assert_eq!(export_unwrapped_bytes(&kms, OUTSIDER, &uid).await?, clear);
    assert_eq!(
        kms.database
            .get_parameter(KEK_MIGRATED_FROM_PARAM)
            .await?
            .as_deref(),
        Some(HSM_KEK)
    );
    let decrypts = hsm.decrypt_calls.load(Ordering::SeqCst);
    migrate_from_previous_kek(&kms).await?;
    assert_eq!(
        hsm.decrypt_calls.load(Ordering::SeqCst),
        decrypts,
        "the marker skips the scan"
    );
    Ok(())
}

/// Without `previous_key_encryption_key`, the previous KEK is the one `kek_row_bound` names. Its
/// rows that carry no row binding stay refused: the migration must not make them readable.
#[tokio::test]
async fn test_kek_migration_detected_from_row_binding_marker() -> KResult<()> {
    let sqlite_path = get_tmp_sqlite_path();
    let (kms, _) = kms_with_fake_hsm_handle(aes_gcm_kek_conf(&sqlite_path), false).await?;
    let uid_a = create_aes_key(&kms, OUTSIDER).await?;
    let uid_b = create_aes_key(&kms, OUTSIDER).await?;
    let clear_a = export_unwrapped_bytes(&kms, OUTSIDER, &uid_a).await?;
    bind_stored_objects(&kms).await?;
    assert_eq!(
        kms.database
            .get_parameter(KEK_ROW_BOUND_PARAM)
            .await?
            .as_deref(),
        Some(HSM_KEK)
    );
    // rewrite `uid_b` the way a release without row binding stored it: unbound
    let user = UserId::from(OUTSIDER);
    let owm = kms
        .database
        .retrieve_object(&uid_b)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid_b.clone()))?;
    let mut object = kms.get_unwrapped(&uid_b, owm.object(), &user).await?;
    wrap_object(
        &mut object,
        &KeyWrappingSpecification {
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: UniqueIdentifier::TextString(HSM_KEK.to_owned()),
                cryptographic_parameters: kms.params.key_wrapping_algorithm.clone(),
            }),
            encoding_option: Some(EncodingOption::NoEncoding),
            ..KeyWrappingSpecification::default()
        },
        &kms,
        &user,
    )
    .await?;
    kms.database
        .update_object(&uid_b, &object, owm.attributes(), None)
        .await?;
    drop(kms);

    let mut conf = ecdh_kek_conf();
    conf.db.sqlite_path = sqlite_path.clone();
    let (kms, _) = kms_with_given_fake_hsm(conf, FakeHsm::new(false).with_ecdh_kek()?).await?;
    ensure_kek_wrapping(&kms).await?;
    migrate_from_previous_kek(&kms).await?;

    assert_eq!(
        stored_algorithm(&kms, &uid_a).await?,
        Some(CryptographicAlgorithm::ECDH)
    );
    assert_eq!(
        export_unwrapped_bytes(&kms, OUTSIDER, &uid_a).await?,
        clear_a
    );
    assert_eq!(
        kms.database.find_all_wrapped_by(HSM_KEK).await?,
        vec![uid_b.clone()]
    );
    let refused = export_unwrapped_bytes(&kms, OUTSIDER, &uid_b)
        .await
        .expect_err("the migration must not bind an unbound row");
    assert!(
        refused.to_string().contains("not bound to this row"),
        "{refused}"
    );
    assert_eq!(
        kms.database
            .get_parameter(KEK_MIGRATED_FROM_PARAM)
            .await?
            .as_deref(),
        Some(HSM_KEK)
    );
    bind_stored_objects(&kms).await?;
    assert_eq!(
        kms.database
            .get_parameter(KEK_ROW_BOUND_PARAM)
            .await?
            .as_deref(),
        Some(ECDH_KEK)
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

/// `ecdh-aes-key-wrap`: neither the key material nor `T` is sent to the HSM. `FakeHsm::new(true)`
/// makes every HSM `encrypt` fail, so a `C_Encrypt` of anything would break the test; every unwrap
/// goes through `rewrap_under_ecdh`, never through `decrypt`.
#[tokio::test]
async fn test_ecdh_kek_sends_neither_key_material_nor_t_to_the_hsm() -> KResult<()> {
    let (kms, hsm) =
        kms_with_given_fake_hsm(ecdh_kek_conf(), FakeHsm::new(true).with_ecdh_kek()?).await?;

    // the startup probe makes one wrap and one HSM unwrap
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
        assert_eq!(
            stored_algorithm(&kms, uid).await?,
            Some(CryptographicAlgorithm::ECDH),
            "{uid}"
        );
        let stored = stored_wrapped(&kms, uid).await?;
        assert_eq!(
            stored.first(),
            Some(&0x04),
            "{uid}: e_pk is an uncompressed point"
        );
        assert!(stored.len() > 97 + 40, "{uid}: e_pk ‖ wk");
    }
    // the unwrapped cache is disabled: each use unwraps through the HSM
    assert_eq!(
        export_unwrapped_bytes(&kms, OUTSIDER, &uid).await?.len(),
        32
    );
    encrypt(&kms, OUTSIDER, &rekeyed).await?;
    assert!(hsm.rewrap_calls.load(Ordering::SeqCst) >= 3);
    assert_eq!(hsm.decrypt_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

/// The KEK is the HSM EC key, not a KMS secret: a restarted KMS (new process, empty cache, new
/// ephemeral keys) unwraps an old row through the same HSM key, and a row wrapped under another HSM
/// key of the same UID fails closed instead of falling back to a plain `decrypt`.
#[tokio::test]
async fn test_ecdh_kek_survives_a_restart_and_fails_closed_on_another_hsm_key() -> KResult<()> {
    let sqlite_path = get_tmp_sqlite_path();
    let conf = || {
        let mut conf = ecdh_kek_conf();
        conf.db.sqlite_path = sqlite_path.clone();
        conf
    };
    let (kms, first) =
        kms_with_given_fake_hsm(conf(), FakeHsm::new(false).with_ecdh_kek()?).await?;
    let uid = create_aes_key(&kms, OUTSIDER).await?;
    let clear_key = export_unwrapped_bytes(&kms, OUTSIDER, &uid).await?;
    drop(kms);

    // restart against the same HSM key: the stored `e_pk` is all the HSM needs to re-derive `T`
    let same_key = FakeHsm {
        ecdh_kek: first.ecdh_kek.clone(),
        ..FakeHsm::new(false)
    };
    let (kms, hsm) = kms_with_given_fake_hsm(conf(), same_key).await?;
    ensure_kek_wrapping(&kms).await?;
    assert_eq!(
        export_unwrapped_bytes(&kms, OUTSIDER, &uid).await?,
        clear_key
    );
    assert_eq!(
        hsm.rewrap_calls.load(Ordering::SeqCst),
        2,
        "probe, then the old row"
    );
    drop(kms);

    // a new HSM holds another EC key under the same UID: the probe uses the new key and passes
    let (kms, hsm) = kms_with_given_fake_hsm(conf(), FakeHsm::new(false).with_ecdh_kek()?).await?;
    ensure_kek_wrapping(&kms).await?;
    let probe_calls = hsm.rewrap_calls.load(Ordering::SeqCst);
    assert_eq!(probe_calls, 1);
    // the HSM re-derives a value under the new key: the AES-KWP integrity check refuses it
    export_unwrapped_bytes(&kms, OUTSIDER, &uid)
        .await
        .unwrap_err();
    assert_eq!(hsm.rewrap_calls.load(Ordering::SeqCst), probe_calls + 1);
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

/// KMIP 2.1 §11.62: wrapping with an HSM key, or a sensitive HSM key leaving through
/// `C_WrapKey`, supports only the Encrypt Wrapping Method; MAC/sign is `Feature_Not_Supported`.
#[tokio::test]
async fn test_hsm_wrap_mac_sign_is_feature_not_supported() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(rsa_aes_key_wrap_conf(false), false).await?;
    let dek = create_aes_key(&kms, ADMIN).await?;
    let mac_sign = |uid: &str| KeyWrappingSpecification {
        wrapping_method: WrappingMethod::MACSign,
        encryption_key_information: Some(EncryptionKeyInformation {
            unique_identifier: UniqueIdentifier::TextString(uid.to_owned()),
            cryptographic_parameters: None,
        }),
        ..KeyWrappingSpecification::default()
    };
    for uid in [dek.as_str(), EXTERNAL_AES] {
        let refused = kms
            .get(
                Get {
                    unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
                    key_wrapping_specification: Some(mac_sign(HSM_KEY)),
                    ..Get::default()
                },
                &UserId::from(ADMIN),
            )
            .await
            .expect_err("only the Encrypt wrapping method is supported");
        assert!(
            matches!(
                refused,
                KmsError::Kmip21Error(ErrorReason::Feature_Not_Supported, _)
            ),
            "{uid}: {refused:?}"
        );
    }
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

/// JOSE scenarios 1 and 2 on a KMS configured with `ecdh-aes-key-wrap`: every stored key,
/// public ones included, is KEK-wrapped, and the HSM RSA private key only releases a JWE CEK
/// wrapped under an ECDH-derived key, never through `C_Decrypt`.
#[tokio::test]
async fn test_ecdh_kek_jose_scenarios() -> KResult<()> {
    use crate::tests::{hsm::jose_scenarios, test_utils};

    // unauthenticated requests run as the default user, which also owns the JWKS keys
    const USER: &str = "admin";
    let (kms, hsm) = kms_with_given_fake_hsm(
        ecdh_kek_conf(),
        FakeHsm::new(false).with_ecdh_kek()?.with_jwe_rsa()?,
    )
    .await?;
    ensure_kek_wrapping(&kms).await?;
    let app = test_utils::test_app_with_kms(kms.clone(), None).await;

    // ── Scenario 1: Kpub_Estreem imported, CEK = KMS key Ksym wrapped under it ──
    let estreem_kid = jose_scenarios::scenario_1(&app, &kms, USER).await?;
    assert_eq!(
        stored_algorithm(&kms, &estreem_kid).await?,
        Some(CryptographicAlgorithm::ECDH),
        "the imported public key is KEK-wrapped"
    );

    // ── Scenario 2: Kpub_id (DB copy of the HSM public key) published and decrypted by the HSM ──
    grant(&kms, JWE_RSA, USER, KmipOperation::Decrypt).await?;
    let (kpub_id, public_key) = import_jwe_kpub(&kms, &hsm, USER).await?;
    assert_eq!(
        stored_algorithm(&kms, &kpub_id).await?,
        Some(CryptographicAlgorithm::ECDH)
    );
    jose_scenarios::scenario_2(&app, &kms, &kpub_id, &public_key).await?;
    // the unwrapped cache (which also holds CEKs) is disabled: one HSM call per decrypt request,
    // the valid one and the tampered one
    assert_eq!(hsm.rsa_rewrap_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        hsm.decrypt_calls.load(Ordering::SeqCst),
        0,
        "the CEK must not come out of the HSM through C_Decrypt"
    );
    Ok(())
}

/// Import the public half of `JWE_RSA` as the `jwks`-tagged key `Kpub_id` linked to the HSM
/// private key, owned by `user`; returns its UID and the public key.
async fn import_jwe_kpub(
    kms: &KMS,
    hsm: &FakeHsm,
    user: &str,
) -> KResult<(String, PKey<openssl::pkey::Public>)> {
    use cosmian_kms_server_database::reexport::{
        cosmian_kmip::kmip_2_1::requests::import_object_request,
        cosmian_kms_crypto::openssl::openssl_public_key_to_kmip,
    };

    let hsm_rsa = hsm
        .jwe_rsa
        .as_ref()
        .ok_or_else(|| KmsError::Default("fake HSM without JWE_RSA".to_owned()))?;
    let public_key = PKey::public_key_from_der(&hsm_rsa.public_key_to_der()?)?;
    let object = openssl_public_key_to_kmip(
        &public_key,
        KeyFormatType::PKCS8,
        Some(CryptographicUsageMask::Encrypt),
    )?;
    let mut attributes = object.attributes().cloned().unwrap_or_default();
    attributes.set_link(
        LinkType::PrivateKeyLink,
        LinkedObjectIdentifier::TextString(JWE_RSA.to_owned()),
    );
    let kpub_id = format!("kpub-{}", Uuid::new_v4());
    kms.import(
        import_object_request(
            VENDOR_ID_COSMIAN,
            Some(kpub_id.clone()),
            object,
            Some(attributes),
            false,
            false,
            ["jwks"],
        )?,
        &UserId::from(user),
    )
    .await?;
    Ok((kpub_id, public_key))
}

/// JOSE scenarios 1 and 2 on the classic setup: an HSM AES `key_encryption_key` with the
/// default `aes-gcm` algorithm. Every stored key is wrapped by the HSM, and the HSM RSA private
/// key releases the JWE CEK through `C_Decrypt` (no ECDH rewrap).
#[tokio::test]
async fn test_aes_kek_jose_scenarios() -> KResult<()> {
    use crate::tests::{hsm::jose_scenarios, test_utils};

    const USER: &str = "admin";
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(HSM_KEK.to_owned());
    conf.db.disable_unwrapped_cache = true;
    let (kms, hsm) = kms_with_given_fake_hsm(conf, FakeHsm::new(false).with_jwe_rsa()?).await?;
    ensure_kek_wrapping(&kms).await?;
    let app = test_utils::test_app_with_kms(kms.clone(), None).await;

    let estreem_kid = jose_scenarios::scenario_1(&app, &kms, USER).await?;
    assert_eq!(
        stored_algorithm(&kms, &estreem_kid).await?,
        Some(CryptographicAlgorithm::AES),
        "the imported public key is wrapped by the HSM AES KEK"
    );

    grant(&kms, JWE_RSA, USER, KmipOperation::Decrypt).await?;
    let (kpub_id, public_key) = import_jwe_kpub(&kms, &hsm, USER).await?;
    assert_eq!(
        stored_algorithm(&kms, &kpub_id).await?,
        Some(CryptographicAlgorithm::AES)
    );
    jose_scenarios::scenario_2(&app, &kms, &kpub_id, &public_key).await?;
    assert_eq!(hsm.rsa_rewrap_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

/// RSA transport key on a KMS configured with `ecdh-aes-key-wrap`: the transport key (a KMS RSA key pair,
/// itself KEK-wrapped) is trusted by the HSM, `C_WrapKey` exports the sensitive HSM key under it,
/// and once imported the KMS opens it with the KEK-unwrapped transport private key.
#[tokio::test]
async fn test_rsa_transport_key_export_with_ecdh_kek() -> KResult<()> {
    let (kms, hsm) =
        kms_with_given_fake_hsm(ecdh_kek_conf(), FakeHsm::new(false).with_ecdh_kek()?).await?;
    ensure_kek_wrapping(&kms).await?;
    let request = create_rsa_key_pair_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString(
            "test_rsa_transport_key_ecdh".to_owned(),
        )),
        EMPTY_TAGS,
        3072,
        false,
        None,
    )?;
    let transport_key = kms
        .create_key_pair(request, &UserId::from(ADMIN))
        .await?
        .public_key_unique_identifier
        .to_string();
    assert_eq!(
        stored_algorithm(&kms, &transport_key).await?,
        Some(CryptographicAlgorithm::ECDH),
        "the transport key is KEK-wrapped in the database"
    );
    hsm.trust(
        transport_key.as_bytes(),
        kmip_public_key_to_openssl(&export_unwrapped(&kms, ADMIN, &transport_key).await?)?,
    )?;

    let wrapped = export_external_aes_under(&kms, ADMIN, &transport_key, None).await?;
    assert_eq!(wrapped_block(wrapped.key_block()?)?.len(), 384);
    assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), 1);

    import_active_aes(&kms, "test-aes-transport-ecdh", wrapped).await?;
    assert!(is_stored_wrapped_by(&kms, "test-aes-transport-ecdh", &transport_key).await?);
    assert_eq!(
        export_unwrapped_bytes(&kms, ADMIN, "test-aes-transport-ecdh").await?,
        vec![5_u8; 32]
    );
    Ok(())
}

// ─── hsm_transport_key ────────────────────────────────────────────────────

/// Server config with `hsm_transport_key = xk`, and `HSM_KEK` as server KEK when `kek`.
fn transport_key_conf(xk: &str, kek: bool) -> ClapConfig {
    let mut conf = https_clap_config();
    conf.hsm_transport_key = Some(xk.to_owned());
    if kek {
        conf.key_encryption_key = Some(HSM_KEK.to_owned());
    }
    conf
}

/// As `ADMIN`, create the key pair `tk` (RSA-2048 or NIST P-384), self-sign its public key into
/// `tk_cert`, and load the public key in the HSM under its UID, which is returned.
async fn transport_key_pair(kms: &KMS, hsm: &FakeHsm, rsa: bool) -> KResult<String> {
    let private_key_id = Some(UniqueIdentifier::TextString("tk".to_owned()));
    let admin = UserId::from(ADMIN);
    let pk = if rsa {
        let request = create_rsa_key_pair_request(
            VENDOR_ID_COSMIAN,
            private_key_id,
            EMPTY_TAGS,
            2048,
            false,
            None,
        )?;
        kms.create_key_pair(request, &admin).await?
    } else {
        let request = create_ec_key_pair_request(
            VENDOR_ID_COSMIAN,
            private_key_id,
            EMPTY_TAGS,
            RecommendedCurve::P384,
            EcKeyUsage::SignAndKeyAgreement,
            false,
            None,
        )?;
        kms.create_key_pair(request, &admin).await?
    }
    .public_key_unique_identifier
    .to_string();
    let mut attributes = Attributes {
        object_type: Some(ObjectType::Certificate),
        unique_identifier: Some(UniqueIdentifier::TextString("tk_cert".to_owned())),
        certificate_attributes: Some(Box::new(CertificateAttributes::parse_subject_line(
            "CN=kms-transport-key",
        )?)),
        activation_date: Some(
            cosmian_kms_server_database::reexport::cosmian_kmip::time_normalize()?,
        ),
        ..Attributes::default()
    };
    attributes.set_requested_validity_days(VENDOR_ID_COSMIAN, 30);
    kms.certify(
        Certify {
            unique_identifier: Some(UniqueIdentifier::TextString(pk.clone())),
            attributes: Some(attributes),
            ..Certify::default()
        },
        &admin,
    )
    .await?;
    hsm.trust(
        pk.as_bytes(),
        kmip_public_key_to_openssl(&export_unwrapped(kms, ADMIN, &pk).await?)?,
    )?;
    Ok(pk)
}

/// As `ADMIN`, create the AES-256 key `tk_aes` and load it in the HSM under that UID.
async fn transport_key_aes(kms: &KMS, hsm: &FakeHsm) -> KResult<()> {
    create_transport_key_aes(kms).await?;
    hsm.trust_aes(
        b"tk_aes",
        &export_unwrapped_bytes(kms, ADMIN, "tk_aes").await?,
    )?;
    Ok(())
}

/// As `ADMIN`, create the AES-256 key `tk_aes` in the KMS only.
async fn create_transport_key_aes(kms: &KMS) -> KResult<()> {
    let request = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString("tk_aes".to_owned())),
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?;
    kms.create(request, &UserId::from(ADMIN)).await?;
    Ok(())
}

/// Encrypt with the sensitive HSM key `EXTERNAL_AES` (whose bytes are `[5; 32]`) three times: the
/// KMS ran AES-GCM itself on the key the HSM wrapped for it, with a single `C_WrapKey`. The fake
/// HSM `encrypt` would have returned the bitwise NOT of the plaintext.
async fn assert_encrypts_locally(kms: &Arc<KMS>, hsm: &FakeHsm) -> KResult<()> {
    assert_encrypts_locally_after(kms, hsm, 0).await
}

/// As [`assert_encrypts_locally`], when the HSM had already received `wrap_calls_before`
/// `C_WrapKey` calls.
async fn assert_encrypts_locally_after(
    kms: &Arc<KMS>,
    hsm: &FakeHsm,
    wrap_calls_before: usize,
) -> KResult<()> {
    let ciphertext = symmetric_encrypt(EXTERNAL_AES, ADMIN, kms, b"plaintext").await?;
    symmetric_encrypt(EXTERNAL_AES, ADMIN, kms, b"plaintext").await?;
    symmetric_encrypt(EXTERNAL_AES, ADMIN, kms, b"plaintext").await?;
    let (iv, rest) = ciphertext.split_at(12);
    let (data, tag) = rest.split_at(rest.len() - 16);
    assert_eq!(
        decrypt_aead(Cipher::aes_256_gcm(), &[5; 32], Some(iv), &[], data, tag)?,
        b"plaintext"
    );
    assert_eq!(
        hsm.wrap_key_calls.load(Ordering::SeqCst),
        wrap_calls_before + 1
    );
    assert_eq!(
        symmetric_decrypt(EXTERNAL_AES, ADMIN, kms, &ciphertext).await?,
        b"plaintext"
    );
    Ok(())
}

async fn encrypt_in_hsm(kms: &KMS, uid: &str) -> KResult<Option<Vec<u8>>> {
    let request = Encrypt {
        unique_identifier: Some(UniqueIdentifier::TextString(uid.to_owned())),
        data: Some(b"plaintext".to_vec().into()),
        ..Encrypt::default()
    };
    Ok(kms
        .encrypt(request, &UserId::from(ADMIN))
        .await?
        .data
        .map(|data| data.to_vec()))
}

/// The transport key is a self-signed RSA certificate.
#[tokio::test]
async fn test_hsm_transport_key_certificate_rsa() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_cert", false), false).await?;
    transport_key_pair(&kms, &hsm, true).await?;
    assert_encrypts_locally(&kms, &hsm).await
}

/// The transport key is a self-signed NIST P-384 certificate (`CKM_ECDH_AES_KEY_WRAP`).
#[tokio::test]
async fn test_hsm_transport_key_certificate_ec_p384() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_cert", false), false).await?;
    transport_key_pair(&kms, &hsm, false).await?;
    assert_encrypts_locally(&kms, &hsm).await
}

/// The transport key is named by the UID of the private key, or of the public key.
#[tokio::test]
async fn test_hsm_transport_key_private_and_public_key_uids() -> KResult<()> {
    for xk in ["tk", "tk_pk"] {
        let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf(xk, false), false).await?;
        let pk = transport_key_pair(&kms, &hsm, true).await?;
        assert_eq!(pk, "tk_pk");
        assert_encrypts_locally(&kms, &hsm).await?;
    }
    Ok(())
}

/// The transport key is an AES key: the HSM wraps with AES key wrap (RFC 3394).
#[tokio::test]
async fn test_hsm_transport_key_aes_key() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_aes", false), false).await?;
    transport_key_aes(&kms, &hsm).await?;
    assert_encrypts_locally(&kms, &hsm).await
}

/// With an HSM AES server KEK, the transport key is KEK-wrapped in the database, and the KMS
/// still opens what the HSM wraps.
#[tokio::test]
async fn test_hsm_transport_key_with_hsm_aes_kek() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_cert", true), false).await?;
    transport_key_pair(&kms, &hsm, true).await?;
    assert!(is_stored_wrapped_by(&kms, "tk", HSM_KEK).await?);
    assert_encrypts_locally(&kms, &hsm).await?;

    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_aes", true), false).await?;
    transport_key_aes(&kms, &hsm).await?;
    assert!(is_stored_wrapped_by(&kms, "tk_aes", HSM_KEK).await?);
    assert_encrypts_locally(&kms, &hsm).await
}

/// A key the HSM refuses to wrap is used inside the HSM, and the refusal is remembered: the HSM
/// is asked once.
#[tokio::test]
async fn test_hsm_transport_key_falls_back_for_non_extractable_keys() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_cert", false), false).await?;
    transport_key_pair(&kms, &hsm, true).await?;
    for _ in 0..3 {
        assert_eq!(
            encrypt_in_hsm(&kms, "hsm::0::non_extractable_aes").await?,
            Some(bitwise_not(b"plaintext"))
        );
    }
    assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

/// Without the setting, Encrypt runs in the HSM and nothing is wrapped.
#[tokio::test]
async fn test_hsm_transport_key_off_uses_the_hsm() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(https_clap_config(), false).await?;
    assert_eq!(
        encrypt_in_hsm(&kms, EXTERNAL_AES).await?,
        Some(bitwise_not(b"plaintext"))
    );
    assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

/// An HSM copy that is not the KMS key makes the KMS fail: no fallback, no ciphertext, nothing
/// cached; the right copy works again at once.
#[tokio::test]
async fn test_hsm_transport_key_fails_closed_on_a_substituted_copy() -> KResult<()> {
    const NOT_THE_KMS_KEY: &str = "is not the KMS transport key";
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk", false), false).await?;
    let pk = transport_key_pair(&kms, &hsm, true).await?;
    let right = kmip_public_key_to_openssl(&export_unwrapped(&kms, ADMIN, &pk).await?)?;
    let other = Rsa::generate(2048)?;
    hsm.trust(
        pk.as_bytes(),
        PKey::from_rsa(Rsa::public_key_from_der(&other.public_key_to_der()?)?)?,
    )?;
    for attempt in 1..=2 {
        let error = symmetric_encrypt(EXTERNAL_AES, ADMIN, &kms, b"plaintext")
            .await
            .expect_err("the HSM copy is not the KMS key");
        assert!(error.to_string().contains(NOT_THE_KMS_KEY), "{error}");
        // every attempt asks the HSM again: a failure is never cached
        assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), attempt);
    }
    hsm.trust(pk.as_bytes(), right)?;
    assert_encrypts_locally_after(&kms, &hsm, 2).await?;

    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_aes", false), false).await?;
    transport_key_aes(&kms, &hsm).await?;
    let right = export_unwrapped_bytes(&kms, ADMIN, "tk_aes").await?;
    hsm.trust_aes(b"tk_aes", &[9; 32])?;
    let error = symmetric_encrypt(EXTERNAL_AES, ADMIN, &kms, b"plaintext")
        .await
        .expect_err("the HSM copy is not the KMS key");
    assert!(error.to_string().contains(NOT_THE_KMS_KEY), "{error}");
    assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), 1);
    hsm.trust_aes(b"tk_aes", &right)?;
    assert_encrypts_locally_after(&kms, &hsm, 1).await
}

/// `ReKey` of the AES transport key: the newest generation is used once the HSM holds its copy,
/// and until then the previous (`Deactivated`) one stands in. Nothing is reconfigured.
#[tokio::test]
async fn test_hsm_transport_key_follows_rotation() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_aes", false), false).await?;
    transport_key_aes(&kms, &hsm).await?;
    let new_uid = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString("tk_aes".to_owned())),
                ..ReKey::default()
            },
            &UserId::from(ADMIN),
        )
        .await?
        .unique_identifier
        .to_string();
    // the HSM has no copy of `new_uid` yet: `C_WrapKey` under it, then under `tk_aes`
    assert_encrypts_locally_after(&kms, &hsm, 1).await?;

    // the copy of the newest generation is loaded; the old copy would now fail the integrity check
    hsm.trust_aes(
        new_uid.as_bytes(),
        &export_unwrapped_bytes(&kms, ADMIN, &new_uid).await?,
    )?;
    hsm.trust_aes(b"tk_aes", &[9; 32])?;
    kms.database
        .unwrapped_cache()
        .clear_cache(EXTERNAL_AES)
        .await;
    assert_encrypts_locally_after(&kms, &hsm, 2).await
}

/// `ReKeyKeyPair` of the transport key pair, named by its private key or by its certificate (which
/// `ReKeyKeyPair` does not link to the new pair): the new public key is the HSM copy.
#[tokio::test]
async fn test_hsm_transport_key_follows_key_pair_rotation() -> KResult<()> {
    for setting in ["tk", "tk_cert"] {
        let (kms, hsm) =
            kms_with_fake_hsm_handle(transport_key_conf(setting, false), false).await?;
        let old_pk = transport_key_pair(&kms, &hsm, true).await?;
        let new_pk = kms
            .rekey_keypair(
                ReKeyKeyPair {
                    private_key_unique_identifier: Some(UniqueIdentifier::TextString(
                        "tk".to_owned(),
                    )),
                    ..ReKeyKeyPair::default()
                },
                &UserId::from(ADMIN),
            )
            .await?
            .public_key_unique_identifier
            .to_string();
        hsm.trust(
            new_pk.as_bytes(),
            kmip_public_key_to_openssl(&export_unwrapped(&kms, ADMIN, &new_pk).await?)?,
        )?;
        // the old key pair cannot open what the HSM wraps under this copy
        hsm.trust(
            old_pk.as_bytes(),
            PKey::from_rsa(Rsa::public_key_from_der(
                &Rsa::generate(2048)?.public_key_to_der()?,
            )?)?,
        )?;
        assert_encrypts_locally(&kms, &hsm).await?;
    }
    Ok(())
}

/// A newest generation that is still `PreActive` (`ReKey` with an offset) is not used: the previous
/// one stands in, without asking the HSM about the `PreActive` one.
#[tokio::test]
async fn test_hsm_transport_key_pre_active_generation_waits() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_aes", false), false).await?;
    transport_key_aes(&kms, &hsm).await?;
    kms.rekey(
        ReKey {
            unique_identifier: Some(UniqueIdentifier::TextString("tk_aes".to_owned())),
            offset: Some(3600),
            ..ReKey::default()
        },
        &UserId::from(ADMIN),
    )
    .await?;
    assert_encrypts_locally(&kms, &hsm).await
}

/// A generation created by `ReKey` with an offset is used once its activation date has passed,
/// although its stored state is still `PreActive`: `C_WrapKey` is asked about it first.
#[tokio::test]
async fn test_hsm_transport_key_uses_a_generation_once_activated() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_aes", false), false).await?;
    transport_key_aes(&kms, &hsm).await?;
    kms.rekey(
        ReKey {
            unique_identifier: Some(UniqueIdentifier::TextString("tk_aes".to_owned())),
            offset: Some(1),
            ..ReKey::default()
        },
        &UserId::from(ADMIN),
    )
    .await?;
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    // `C_WrapKey` under the activated generation (no copy yet), then under `tk_aes`
    assert_encrypts_locally_after(&kms, &hsm, 1).await
}

/// With no copy of the transport key on the slot the request fails instead of running in the HSM,
/// and the miss is not remembered: the copy is used once it is loaded.
#[tokio::test]
async fn test_hsm_transport_key_fails_without_hsm_copy() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_aes", false), false).await?;
    create_transport_key_aes(&kms).await?;
    for attempt in 1..=2 {
        let error = symmetric_encrypt(EXTERNAL_AES, ADMIN, &kms, b"plaintext")
            .await
            .expect_err("the HSM holds no copy of tk_aes");
        assert!(
            error.to_string().contains("holds no copy of tk_aes"),
            "{error}"
        );
        assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), attempt);
    }
    hsm.trust_aes(
        b"tk_aes",
        &export_unwrapped_bytes(&kms, ADMIN, "tk_aes").await?,
    )?;
    assert_encrypts_locally_after(&kms, &hsm, 2).await
}

/// Only a certificate, a key pair or an AES key can be the transport key.
#[tokio::test]
async fn test_hsm_transport_key_rejects_unsupported_key_types() -> KResult<()> {
    let (kms, _hsm) =
        kms_with_fake_hsm_handle(transport_key_conf("tk_secret", false), false).await?;
    let object = Object::SecretData(SecretData {
        secret_data_type: SecretDataType::Password,
        key_block: KeyBlock {
            key_format_type: KeyFormatType::Raw,
            key_compression_type: None,
            key_value: Some(KeyValue::ByteString(vec![1_u8; 32].into())),
            cryptographic_algorithm: None,
            cryptographic_length: Some(256),
            key_wrapping_data: None,
        },
    });
    let import = Import {
        unique_identifier: UniqueIdentifier::TextString("tk_secret".to_owned()),
        object_type: ObjectType::SecretData,
        replace_existing: None,
        key_wrap_type: Some(KeyWrapType::NotWrapped),
        attributes: Attributes::default(),
        object,
    };
    kms.import(import, &UserId::from(ADMIN)).await?;
    let error = symmetric_encrypt(EXTERNAL_AES, ADMIN, &kms, b"plaintext")
        .await
        .expect_err("a SecretData cannot be the transport key");
    assert!(
        error
            .to_string()
            .contains("a certificate, a public or private key, or a symmetric key is expected"),
        "{error}"
    );
    Ok(())
}

/// The clear copy kept in the unwrapped cache is not a credential: a user without a grant on the
/// HSM key is denied whoever warmed the cache, and a grant needs no further `C_WrapKey`.
#[tokio::test]
async fn test_hsm_transport_key_cache_hit_is_authorized_like_a_miss() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_cert", false), false).await?;
    transport_key_pair(&kms, &hsm, true).await?;
    // ADMIN warms the cache
    symmetric_encrypt(EXTERNAL_AES, ADMIN, &kms, b"plaintext").await?;
    assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), 1);

    symmetric_encrypt(EXTERNAL_AES, OUTSIDER, &kms, b"plaintext")
        .await
        .expect_err("no grant on the HSM key: denied on a cache hit");
    let ciphertext = symmetric_encrypt(EXTERNAL_AES, ADMIN, &kms, b"plaintext").await?;
    symmetric_decrypt(EXTERNAL_AES, OUTSIDER, &kms, &ciphertext)
        .await
        .expect_err("no grant on the HSM key: Decrypt is denied too");

    grant(&kms, EXTERNAL_AES, GRANTEE, KmipOperation::Encrypt).await?;
    symmetric_encrypt(EXTERNAL_AES, GRANTEE, &kms, b"plaintext").await?;
    symmetric_decrypt(EXTERNAL_AES, GRANTEE, &kms, &ciphertext)
        .await
        .expect_err("the Encrypt grant does not give Decrypt");
    assert_eq!(hsm.wrap_key_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

/// Remove every trusted copy from the fake HSM.
fn unload_trusted_copies(hsm: &FakeHsm) -> InterfaceResult<()> {
    let error = |e: &dyn std::fmt::Display| InterfaceError::Default(e.to_string());
    hsm.trusted.lock().map_err(|e| error(&e))?.clear();
    hsm.trusted_aes.lock().map_err(|e| error(&e))?.clear();
    Ok(())
}

/// Startup check: every slot must hold the copy of the transport key, whatever its type (AES key,
/// RSA or EC certificate).
#[tokio::test]
async fn test_hsm_transport_key_startup_check() -> KResult<()> {
    for kind in ["aes", "rsa", "ec"] {
        let setting = if kind == "aes" { "tk_aes" } else { "tk_cert" };
        let (kms, hsm) =
            kms_with_fake_hsm_handle(transport_key_conf(setting, false), false).await?;
        let copy = if kind == "aes" {
            transport_key_aes(&kms, &hsm).await?;
            "tk_aes".to_owned()
        } else {
            transport_key_pair(&kms, &hsm, kind == "rsa").await?
        };
        ensure_hsm_transport_key_on(&kms, &[("hsm", 0)]).await?;

        unload_trusted_copies(&hsm)?;
        let error = ensure_hsm_transport_key_on(&kms, &[("hsm", 0)])
            .await
            .expect_err("the HSM holds no copy");
        assert!(
            error
                .to_string()
                .contains(&format!("has no key hsm::0::{copy}")),
            "{kind}: {error}"
        );
    }
    Ok(())
}

/// A newest generation that is still `PreActive` is checked through the previous one: its copy is
/// enough, and when it is missing the error names the previous UID.
#[tokio::test]
async fn test_hsm_transport_key_startup_check_pre_active_uses_previous() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_aes", false), false).await?;
    transport_key_aes(&kms, &hsm).await?;
    kms.rekey(
        ReKey {
            unique_identifier: Some(UniqueIdentifier::TextString("tk_aes".to_owned())),
            offset: Some(3600),
            ..ReKey::default()
        },
        &UserId::from(ADMIN),
    )
    .await?;
    ensure_hsm_transport_key_on(&kms, &[("hsm", 0)]).await?;

    unload_trusted_copies(&hsm)?;
    let error = ensure_hsm_transport_key_on(&kms, &[("hsm", 0)])
        .await
        .expect_err("the HSM holds no copy");
    assert!(
        error.to_string().contains("has no key hsm::0::tk_aes"),
        "{error}"
    );
    Ok(())
}

/// Only the newest generation is checked: after `ReKey` the old copy is not enough.
#[tokio::test]
async fn test_hsm_transport_key_startup_check_follows_rotation() -> KResult<()> {
    let (kms, hsm) = kms_with_fake_hsm_handle(transport_key_conf("tk_aes", false), false).await?;
    transport_key_aes(&kms, &hsm).await?;
    let new_uid = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString("tk_aes".to_owned())),
                ..ReKey::default()
            },
            &UserId::from(ADMIN),
        )
        .await?
        .unique_identifier
        .to_string();
    let error = ensure_hsm_transport_key_on(&kms, &[("hsm", 0)])
        .await
        .expect_err("only the old copy is loaded");
    assert!(error.to_string().contains(&new_uid), "{error}");
    hsm.trust_aes(
        new_uid.as_bytes(),
        &export_unwrapped_bytes(&kms, ADMIN, &new_uid).await?,
    )?;
    ensure_hsm_transport_key_on(&kms, &[("hsm", 0)]).await
}

/// A `hsm_transport_key` unknown to the KMS fails; an unset one is not checked.
#[tokio::test]
async fn test_hsm_transport_key_startup_check_unknown_and_unset() -> KResult<()> {
    let (kms, _hsm) = kms_with_fake_hsm_handle(transport_key_conf("nope", false), false).await?;
    ensure_hsm_transport_key_on(&kms, &[("hsm", 0)])
        .await
        .expect_err("unknown key");
    let (kms, _hsm) = kms_with_fake_hsm_handle(https_clap_config(), false).await?;
    ensure_hsm_transport_key_on(&kms, &[("hsm", 0)]).await
}

/// An HSM that cannot store `CKA_START_DATE`/`CKA_END_DATE` can only create Active keys: a
/// Deactivation Date or a future Activation Date is refused up front, while the
/// `activation_date = now` sent by the PKCS#11 provider and CNG reaches the HSM.
#[tokio::test]
async fn hsm_without_key_dates_refuses_dated_create() -> KResult<()> {
    let kms = kms_with_fake_hsm(false).await?;
    let now = time::OffsetDateTime::now_utc();
    let create = |activation, deactivation| Create {
        object_type: ObjectType::SymmetricKey,
        attributes: Attributes {
            unique_identifier: Some(UniqueIdentifier::TextString("hsm::0::dated".to_owned())),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            activation_date: activation,
            deactivation_date: deactivation,
            ..Attributes::default()
        },
        protection_storage_masks: None,
    };
    let is_refused = |result: &KResult<_>| {
        matches!(
            result,
            Err(KmsError::Kmip21Error(ErrorReason::Feature_Not_Supported, _))
        )
    };
    let admin = UserId::from(ADMIN);

    for request in [
        create(None, Some(now + time::Duration::days(1))),
        create(Some(now + time::Duration::days(1)), None),
    ] {
        let result = kms.create(request, &admin).await;
        assert!(is_refused(&result), "{result:?}");
    }
    // not refused by the date guard: the failure comes from the HSM itself
    let result = kms.create(create(Some(now), None), &admin).await;
    assert!(!is_refused(&result), "{result:?}");
    Ok(())
}

/// A tag edit on an HSM key is refused instead of reported as saved: the HSM store keeps no
/// tag written after the key was created.
///
/// Guards: Cosmian/kms#1632
#[tokio::test]
async fn hsm_key_tag_edit_is_refused() -> KResult<()> {
    let kms = kms_with_fake_hsm(false).await?;
    let result = kms
        .update_tags(HSM_KEY, |tags| tags.insert("team-a".to_owned()))
        .await;
    assert!(
        matches!(result, Err(KmsError::NotSupported(_))),
        "{result:?}"
    );
    assert!(
        !kms.database
            .retrieve_tags(HSM_KEY)
            .await?
            .contains("team-a")
    );
    Ok(())
}

/// The REST tag routes answer a tag edit on an HSM key with 422, so the client is not told that
/// tags were saved when the HSM store keeps none.
///
/// Guards: Cosmian/kms#1632
#[tokio::test]
async fn hsm_key_tag_edit_over_rest_returns_422() -> KResult<()> {
    use actix_web::test::{TestRequest, call_service};

    use crate::tests::test_utils;

    // unauthenticated requests run as the default user: make it the HSM admin, so the request
    // passes the permission check and reaches the tag edit itself
    let mut conf = https_clap_config();
    conf.default_username = ADMIN.to_owned();
    let kms = kms_with_fake_hsm_conf(conf).await?;
    let app = test_utils::test_app_with_kms(kms.clone(), None).await;
    let uri = format!("/v1/crypto/keys/{HSM_KEY}/tags");
    for request in [TestRequest::post(), TestRequest::delete()] {
        let response = call_service(
            &app,
            request
                .uri(&uri)
                .set_json(serde_json::json!({"tags": ["team-a"]}))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), 422);
    }
    assert!(
        !kms.database
            .retrieve_tags(HSM_KEY)
            .await?
            .contains("team-a")
    );
    Ok(())
}

/// `Import` `object` as `ADMIN` without unwrapping it, so it is stored as given; `hsm_bound`
/// carries the `hsm-bound` marker (an Import request may carry it, it is stored as sent).
async fn import_stored(kms: &KMS, object: Object, hsm_bound: bool) -> KResult<String> {
    let mut attributes = Attributes::default();
    if hsm_bound {
        // what `DeriveKey` stamps on a derived key: it is never extractable
        attributes.set_hsm_bound(VENDOR_ID_COSMIAN);
        attributes.sensitive = Some(true);
        attributes.extractable = Some(false);
    }
    let request = Import {
        unique_identifier: UniqueIdentifier::TextString(Uuid::new_v4().to_string()),
        object_type: ObjectType::SymmetricKey,
        replace_existing: None,
        key_wrap_type: None,
        attributes,
        object,
    };
    Ok(kms
        .import(request, &UserId::from(ADMIN))
        .await?
        .unique_identifier
        .to_string())
}

fn text_uid(uid: &str) -> UniqueIdentifier {
    UniqueIdentifier::TextString(uid.to_owned())
}

/// Assert `result` is an error mentioning `needle`.
fn assert_refused<T: std::fmt::Debug>(result: KResult<T>, needle: &str) {
    match result {
        Err(e) => assert!(e.to_string().contains(needle), "unexpected error: {e}"),
        Ok(ok) => panic!("expected a refusal mentioning `{needle}`, got {ok:?}"),
    }
}

/// A key with a `CKA_UNWRAP_TEMPLATE` (distribution KEK) never opens a plaintext in the KMS,
/// whatever the entry point: Import `NotWrapped`, Export / Get unwrapped, and a direct
/// key-wrap Decrypt. A key without a template keeps working, and so does a key whose template
/// cannot be read... by being refused (fail closed).
#[tokio::test]
async fn test_distribution_kek_never_opens_a_plaintext() -> KResult<()> {
    let hsm = FakeHsm::new(false).with_unwrap_template(b"wrapping_key");
    let (kms, _hsm) = Box::pin(kms_with_given_fake_hsm(https_clap_config(), hsm)).await?;
    let ciphertext = [0x0F_u8; 32];
    let admin = UserId::from(ADMIN);
    let distribution = "key hsm::0::wrapping_key is a distribution KEK";

    let under_kek = import_stored(&kms, key_wrapped_by(HSM_KEY, &ciphertext), false).await?;
    assert_refused(
        import_unwrapped(&kms, ADMIN, key_wrapped_by(HSM_KEY, &ciphertext)).await,
        distribution,
    );
    assert_refused(
        export_unwrapped(&kms, ADMIN, &under_kek).await,
        distribution,
    );
    let get = Get {
        unique_identifier: Some(text_uid(&under_kek)),
        key_wrap_type: Some(KeyWrapType::NotWrapped),
        ..Get::default()
    };
    assert_refused(kms.get(get, &admin).await, distribution);
    let key_wrap_decrypt = |uid: &str| Decrypt {
        unique_identifier: Some(text_uid(uid)),
        data: Some(ciphertext.to_vec()),
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding),
            ..CryptographicParameters::default()
        }),
        ..Decrypt::default()
    };
    assert_refused(
        kms.decrypt(key_wrap_decrypt(HSM_KEY), &admin).await,
        distribution,
    );

    // a caller cannot wrap a key of their choosing under it either (Encrypt in key-wrap mode,
    // or wrapping an object with it)
    let key_wrap_encrypt = |uid: &str| Encrypt {
        unique_identifier: Some(text_uid(uid)),
        data: Some(ciphertext.to_vec().into()),
        cryptographic_parameters: Some(CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding),
            ..CryptographicParameters::default()
        }),
        ..Encrypt::default()
    };
    assert_refused(
        kms.encrypt(key_wrap_encrypt(HSM_KEY), &admin).await,
        distribution,
    );

    // an ordinary HSM key is untouched
    let under_plain = import_stored(&kms, key_wrapped_by(HSM_KEK, &ciphertext), false).await?;
    assert_eq!(
        export_unwrapped_bytes(&kms, ADMIN, &under_plain).await?,
        bitwise_not(&ciphertext)
    );
    // the fake HSM has no key-wrap mechanism: past the guard, the HSM refuses, not the KMS
    let past_guard = kms.decrypt(key_wrap_decrypt(HSM_KEK), &admin).await;
    assert!(
        past_guard.is_err_and(|e| e.to_string().contains("not supported by HSM")),
        "an ordinary HSM key must reach the HSM"
    );

    // a template that cannot be read: refused
    assert_refused(
        import_unwrapped(
            &kms,
            ADMIN,
            key_wrapped_by("hsm::0::unreadable_template", &ciphertext),
        )
        .await,
        "cannot tell whether it is a distribution KEK",
    );
    Ok(())
}

/// A distribution KEK wraps no chosen key through the KMS: neither an object wrapped under it
/// (wrap on create), nor a sensitive HSM key exported under it.
#[tokio::test]
async fn test_distribution_kek_wraps_nothing_for_a_caller() -> KResult<()> {
    let hsm = FakeHsm::new(false).with_unwrap_template(b"wrapping_key");
    let (kms, _hsm) = Box::pin(kms_with_given_fake_hsm(rsa_aes_key_wrap_conf(false), hsm)).await?;
    let distribution = "key hsm::0::wrapping_key is a distribution KEK";

    assert_refused(
        export_external_aes_under(&kms, ADMIN, HSM_KEY, None).await,
        distribution,
    );

    // Export with a Key Wrapping Specification: on a KMS without a server key_encryption_key (with
    // one, a stored key is already wrapped and is returned as stored)
    let hsm = FakeHsm::new(false).with_unwrap_template(b"wrapping_key");
    let (kms, _hsm) = Box::pin(kms_with_given_fake_hsm(https_clap_config(), hsm)).await?;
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
        .create(request, &UserId::from(ADMIN))
        .await?
        .unique_identifier
        .to_string();
    let export = Export {
        unique_identifier: Some(text_uid(&uid)),
        key_wrapping_specification: Some(KeyWrappingSpecification {
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: text_uid(HSM_KEY),
                cryptographic_parameters: None,
            }),
            encoding_option: Some(EncodingOption::NoEncoding),
            ..KeyWrappingSpecification::default()
        }),
        ..Export::default()
    };
    let exported = kms.export(export, &UserId::from(ADMIN)).await;
    assert_refused(exported, distribution);

    // wrap on create
    assert_refused(
        create_key_wrapped_by(&kms, ADMIN, HSM_KEY).await,
        distribution,
    );
    Ok(())
}

/// The server KEK unwraps stored objects through the oracle: it stays exempt from the
/// distribution-KEK check, even carrying a template, and pays no extra HSM call.
#[tokio::test]
async fn test_server_kek_is_exempt_from_the_distribution_kek_guard() -> KResult<()> {
    let mut conf = https_clap_config();
    conf.key_encryption_key = Some(HSM_KEK.to_owned());
    conf.db.disable_unwrapped_cache = true;
    let hsm = FakeHsm::new(false).with_unwrap_template(b"kek");
    let (kms, hsm) = Box::pin(kms_with_given_fake_hsm(conf, hsm)).await?;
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
    assert!(is_stored_wrapped_by(&kms, &uid, HSM_KEK).await?);
    encrypt(&kms, OUTSIDER, &uid).await?;
    assert_eq!(hsm.unwrap_template_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

/// `default_unwrap_types` never applies to an `hsm-bound` object (which only an HSM can unwrap):
/// Export, Get and Destroy of the stored blob keep working.
#[tokio::test]
async fn test_default_unwrap_types_skip_hsm_bound_objects() -> KResult<()> {
    let mut conf = https_clap_config();
    conf.default_unwrap_type = Some(vec!["SymmetricKey".to_owned()]);
    let (kms, _hsm) = Box::pin(kms_with_given_fake_hsm(
        conf,
        FakeHsm::new(false).with_distribution(),
    ))
    .await?;
    let admin = UserId::from(ADMIN);
    let uid = import_stored(&kms, key_wrapped_by(KEK_S, &[0x0F_u8; 32]), true).await?;
    let exported = kms
        .export(
            Export {
                unique_identifier: Some(text_uid(&uid)),
                ..Export::default()
            },
            &admin,
        )
        .await?;
    assert!(exported.object.is_wrapped());
    let got = kms
        .get(
            Get {
                unique_identifier: Some(text_uid(&uid)),
                ..Get::default()
            },
            &admin,
        )
        .await?;
    assert!(got.object.is_wrapped());
    Box::pin(kms.destroy(
        Destroy {
            unique_identifier: Some(text_uid(&uid)),
            ..Destroy::default()
        },
        &admin,
    ))
    .await?;
    Ok(())
}

/// An `hsm-bound` object leaves the KMS only as stored (the distribution artifact, with its
/// attributes): unwrapping or re-wrapping it is refused, whichever way it is asked, even when
/// its wrapping key is an ordinary HSM key.
#[tokio::test]
async fn test_hsm_bound_object_only_leaves_as_stored() -> KResult<()> {
    let (kms, _hsm) = kms_with_distribution_hsm().await?;
    let admin = UserId::from(ADMIN);
    let ciphertext = [0x0F_u8; 32];
    let uid = import_stored(&kms, key_wrapped_by(KEK_S, &ciphertext), true).await?;
    let plain = import_stored(&kms, key_wrapped_by(HSM_KEY, &ciphertext), false).await?;
    // the marker is client-settable: over an ordinary HSM key it lifts no Not-Extractable check
    let forged = import_stored(&kms, key_wrapped_by(HSM_KEY, &ciphertext), true).await?;
    assert_refused(
        kms.export(
            Export {
                unique_identifier: Some(text_uid(&forged)),
                ..Export::default()
            },
            &admin,
        )
        .await,
        "DENIED",
    );

    // as stored: wrapped, with the marker
    let exported = kms
        .export(
            Export {
                unique_identifier: Some(text_uid(&uid)),
                ..Export::default()
            },
            &admin,
        )
        .await?;
    assert!(exported.object.is_wrapped());
    assert!(exported.attributes.is_hsm_bound(VENDOR_ID_COSMIAN));
    let got = kms
        .get(
            Get {
                unique_identifier: Some(text_uid(&uid)),
                ..Get::default()
            },
            &admin,
        )
        .await?;
    assert!(got.object.is_wrapped());

    // unwrapped, or re-wrapped: refused
    let hsm_bound = "is hsm-bound";
    assert_refused(export_unwrapped(&kms, ADMIN, &uid).await, hsm_bound);
    let get_unwrapped = Get {
        unique_identifier: Some(text_uid(&uid)),
        key_wrap_type: Some(KeyWrapType::NotWrapped),
        ..Get::default()
    };
    assert_refused(kms.get(get_unwrapped, &admin).await, hsm_bound);
    let rewrap = Export {
        unique_identifier: Some(text_uid(&uid)),
        key_wrapping_specification: Some(KeyWrappingSpecification {
            encryption_key_information: Some(EncryptionKeyInformation {
                unique_identifier: UniqueIdentifier::TextString(HSM_KEK.to_owned()),
                cryptographic_parameters: None,
            }),
            ..KeyWrappingSpecification::default()
        }),
        ..Export::default()
    };
    assert_refused(
        kms.export(rewrap, &admin).await,
        "cannot be exported unwrapped or re-wrapped",
    );

    // the stored-object funnel refuses it too (cache, rekey, internal readers)
    let stored = kms
        .database
        .retrieve_object_arc(&uid)
        .await?
        .ok_or_else(|| KmsError::ItemNotFound(uid.clone()))?;
    assert_refused(
        kms.get_unwrapped(&uid, stored.object(), &admin).await,
        "hsm-bound: it can only be unwrapped inside an HSM",
    );

    // an object without the marker is unaffected
    assert_eq!(
        export_unwrapped_bytes(&kms, ADMIN, &plain).await?,
        bitwise_not(&ciphertext)
    );
    Ok(())
}

/// Only the server stamps `hsm-bound` and the derivation parameters: Set and Delete Attribute
/// refuse them, on an object that has them and on one that does not.
#[tokio::test]
async fn test_hsm_bound_attributes_are_read_only() -> KResult<()> {
    let kms = kms_with_fake_hsm(false).await?;
    let admin = UserId::from(ADMIN);
    let bound = import_stored(&kms, key_wrapped_by(HSM_KEY, &[0x0F; 32]), true).await?;
    let plain = import_stored(&kms, key_wrapped_by(HSM_KEY, &[0x0F; 32]), false).await?;

    for uid in [&bound, &plain] {
        for (name, value) in [
            (VENDOR_ATTR_HSM_BOUND, VendorAttributeValue::Boolean(false)),
            (VENDOR_ATTR_HSM_BOUND, VendorAttributeValue::Boolean(true)),
            (
                VENDOR_ATTR_DERIVATION_COUNTER,
                VendorAttributeValue::LongInteger(1),
            ),
        ] {
            let attribute = Attribute::VendorAttribute(VendorAttribute {
                vendor_identification: VENDOR_ID_COSMIAN.to_owned(),
                attribute_name: name.to_owned(),
                attribute_value: value,
            });
            let set = SetAttribute {
                unique_identifier: Some(text_uid(uid)),
                new_attribute: attribute.clone(),
            };
            assert_refused(kms.set_attribute(set, &admin).await, "read-only");
            let delete = DeleteAttribute {
                unique_identifier: Some(text_uid(uid)),
                current_attribute: Some(attribute),
                attribute_references: None,
            };
            assert_refused(kms.delete_attribute(delete, &admin).await, "read-only");
        }
    }
    let attributes = |uid: &str| {
        let uid = uid.to_owned();
        async {
            Ok::<_, KmsError>(
                kms.database
                    .retrieve_object(&uid)
                    .await?
                    .ok_or(KmsError::ItemNotFound(uid))?
                    .attributes()
                    .clone(),
            )
        }
    };
    assert!(attributes(&bound).await?.is_hsm_bound(VENDOR_ID_COSMIAN));
    assert!(!attributes(&plain).await?.is_hsm_bound(VENDOR_ID_COSMIAN));
    Ok(())
}

/// An HSM key that stored objects are wrapped by cannot be destroyed: they could never be
/// opened again. A key that wraps nothing is destroyed as before.
#[tokio::test]
async fn test_destroy_of_a_referenced_hsm_key_is_refused() -> KResult<()> {
    let (kms, hsm) = Box::pin(kms_with_given_fake_hsm(
        https_clap_config(),
        FakeHsm::new(false),
    ))
    .await?;
    let admin = UserId::from(ADMIN);
    let dependant = import_stored(&kms, key_wrapped_by(HSM_KEY, &[0x0F; 32]), false).await?;
    let destroy = |uid: &str| Destroy {
        unique_identifier: Some(text_uid(uid)),
        ..Destroy::default()
    };

    assert_refused(
        kms.destroy(destroy(HSM_KEY), &admin).await,
        &format!("key {HSM_KEY} wraps 1 object(s) (e.g. {dependant})"),
    );
    assert!(
        hsm.deleted
            .lock()
            .map_err(|e| KmsError::ServerError(e.to_string()))?
            .is_empty()
    );

    kms.destroy(destroy(HSM_KEK), &admin).await?;
    assert_eq!(
        *hsm.deleted
            .lock()
            .map_err(|e| KmsError::ServerError(e.to_string()))?,
        vec![b"kek".to_vec()]
    );
    Ok(())
}

/// Bare keyset UID of the derive-only master key of `FakeHsm::with_distribution` (its latest
/// generation is `hsm::0::mk_g2`).
const MK_KEYSET: &str = "hsm::0::mk";
const MK_LATEST: &str = "hsm::0::mk_g2";
/// The conforming distribution KEKs of `FakeHsm::with_distribution`.
const KEK_S: &str = "hsm::0::kek_s";
const KEK_S2: &str = "hsm::0::kek_s2";
/// The answer to a derivation tuple already reserved: it names no key, owner or KEK.
const ALREADY_RESERVED: &str = "this label, counter and length are already reserved for this \
                                master key";

async fn kms_with_distribution_hsm() -> KResult<(Arc<KMS>, Arc<FakeHsm>)> {
    Box::pin(kms_with_given_fake_hsm(
        https_clap_config(),
        FakeHsm::new(false).with_distribution(),
    ))
    .await
}

async fn derive(
    kms: &KMS,
    user: &str,
    base: &str,
    kek: &str,
    counter: u32,
    uid: Option<&str>,
) -> KResult<String> {
    Ok(kms
        .derive_key(
            derive_request(base, kek, b"payments", counter, uid)?,
            &UserId::from(user),
        )
        .await?
        .unique_identifier
        .to_string())
}

/// `DeriveKey` NIST800-108-C orchestration: base resolution to the latest generation, stored
/// shape, uniqueness, `KEK_S` requirements and slot, authorization, and renewal by Re-Key.
#[tokio::test]
async fn test_hsm_derive_key_orchestration() -> KResult<()> {
    let (kms, _hsm) = kms_with_distribution_hsm().await?;
    let admin = UserId::from(ADMIN);

    let dk_42 = derive(&kms, ADMIN, MK_KEYSET, KEK_S, 42, Some("dk-42")).await?;
    let stored = kms.database.retrieve_object(&dk_42).await?.expect("stored");
    let attributes = stored.attributes();
    assert!(attributes.is_hsm_bound(VENDOR_ID_COSMIAN));
    assert_eq!(attributes.sensitive, Some(true));
    assert_eq!(attributes.extractable, Some(false));
    assert_eq!(attributes.derivation_counter(VENDOR_ID_COSMIAN), Some(42));
    assert_eq!(
        attributes.get_link(LinkType::DerivationBaseObjectLink),
        Some(LinkedObjectIdentifier::TextString(MK_LATEST.to_owned())),
        "a bare keyset UID derives from its latest generation"
    );
    assert_eq!(stored.object().wrapping_key_uid().as_deref(), Some(KEK_S));
    let Some(KeyValue::ByteString(blob)) = stored.object().key_block()?.key_value.as_ref() else {
        panic!("the stored DK must hold the wrapped blob");
    };
    assert_eq!(blob.len(), 32 + 8, "AES-256 under AES-KWP");

    // uniqueness: the same tuple is refused without naming the existing DK, also under another
    // KEK_S (the derived material does not depend on it); the next counter is fine
    for kek in [KEK_S, KEK_S2] {
        let err = derive(&kms, ADMIN, MK_KEYSET, kek, 42, None)
            .await
            .expect_err("a duplicate derivation must be refused");
        assert!(
            matches!(&err, KmsError::Kmip21Error(ErrorReason::Invalid_Field, m)
                if m == &format!("DeriveKey: {ALREADY_RESERVED}")),
            "{err:?}"
        );
        assert!(!err.to_string().contains(&dk_42), "{err}");
    }
    derive(&kms, ADMIN, MK_KEYSET, KEK_S, 43, Some("dk-43")).await?;

    // KEK_S requirements and slot (each failed derivation burns its counter)
    let err = derive(&kms, ADMIN, MK_KEYSET, "hsm::0::bad_kek", 10, None)
        .await
        .expect_err("a non-conforming KEK must be refused");
    assert!(err.to_string().contains("CKA_DECRYPT"), "{err}");
    let err = derive(&kms, ADMIN, MK_KEYSET, "hsm::0::wrapping_key", 11, None)
        .await
        .expect_err("an ordinary key is not a distribution KEK");
    assert!(err.to_string().contains("CKA_UNWRAP_TEMPLATE"), "{err}");
    let err = derive(&kms, ADMIN, MK_KEYSET, "hsm::1::kek_s", 12, None)
        .await
        .expect_err("KEK_S must be on the slot of the master key");
    assert!(err.to_string().contains("same HSM slot"), "{err}");

    // authorization: no grant on the master key, then DeriveKey without Encrypt on KEK_S
    let err = derive(&kms, OUTSIDER, MK_KEYSET, KEK_S, 2, None)
        .await
        .expect_err("a user with no grant must not derive");
    assert!(err.to_string().contains("not found"), "{err}");
    grant(&kms, MK_LATEST, GRANTEE, KmipOperation::DeriveKey).await?;
    let err = derive(&kms, GRANTEE, MK_KEYSET, KEK_S, 2, None)
        .await
        .expect_err("wrapping with KEK_S needs Encrypt on it");
    assert!(matches!(err, KmsError::Unauthorized(_)), "{err:?}");
    grant(&kms, KEK_S, GRANTEE, KmipOperation::Encrypt).await?;
    derive(&kms, GRANTEE, MK_KEYSET, KEK_S, 2, None).await?;
    // another owner cannot re-derive ADMIN's key, nor learn its identifier
    let err = derive(&kms, GRANTEE, MK_KEYSET, KEK_S, 42, None)
        .await
        .expect_err("another owner must not re-derive an existing key");
    assert!(err.to_string().contains(ALREADY_RESERVED), "{err}");
    assert!(!err.to_string().contains(&dk_42), "{err}");

    // the master key is sensitive: the HSM refuses to export it, so the KMS holds a stub and
    // derivation cannot have used its bytes (the control shows a plain key's bytes would show)
    let key_bytes = async |uid: &str| -> KResult<Vec<u8>> {
        let owm = kms.database.retrieve_object(uid).await?.expect("stored");
        Ok(owm
            .object()
            .key_block()?
            .key_bytes()
            .map(|bytes| bytes.to_vec())
            .unwrap_or_default())
    };
    assert!(
        !key_bytes(MK_LATEST).await?.contains(&8),
        "the KMS must not hold the value of a master key"
    );
    assert_eq!(
        key_bytes("hsm::0::wrapping_key").await?,
        vec![1; 32],
        "control: a non-sensitive HSM key is read with its value"
    );

    // renewal: the next free counter (44: 43 is taken), with the replacement links
    let renewed = kms
        .rekey(
            ReKey {
                unique_identifier: Some(UniqueIdentifier::TextString(dk_42.clone())),
                ..ReKey::default()
            },
            &admin,
        )
        .await?
        .unique_identifier
        .to_string();
    let renewed_owm = kms
        .database
        .retrieve_object(&renewed)
        .await?
        .expect("stored");
    assert_eq!(
        renewed_owm
            .attributes()
            .derivation_counter(VENDOR_ID_COSMIAN),
        Some(44)
    );
    assert_eq!(
        renewed_owm
            .attributes()
            .get_link(LinkType::ReplacedObjectLink),
        Some(LinkedObjectIdentifier::TextString(dk_42.clone()))
    );
    let old = kms.database.retrieve_object(&dk_42).await?.expect("stored");
    assert_eq!(
        old.attributes().get_link(LinkType::ReplacementObjectLink),
        Some(LinkedObjectIdentifier::TextString(renewed.clone()))
    );
    assert_refused(
        kms.rekey(
            ReKey {
                unique_identifier: Some(text_uid(&renewed)),
                attributes: Some(Attributes::default()),
                ..ReKey::default()
            },
            &admin,
        )
        .await,
        "accepts no attributes",
    );
    assert_refused(
        kms.rekey(
            ReKey {
                unique_identifier: Some(text_uid(&renewed)),
                offset: Some(i64::MAX),
                ..ReKey::default()
            },
            &admin,
        )
        .await,
        "out of the supported range",
    );
    let before = time::OffsetDateTime::now_utc();
    let delayed = kms
        .rekey(
            ReKey {
                unique_identifier: Some(text_uid(&renewed)),
                offset: Some(60),
                ..ReKey::default()
            },
            &admin,
        )
        .await?
        .unique_identifier
        .to_string();
    let delayed_owm = kms
        .database
        .retrieve_object(&delayed)
        .await?
        .expect("stored");
    assert_eq!(delayed_owm.state(), State::PreActive);
    let activation = delayed_owm
        .attributes()
        .activation_date
        .expect("activation date");
    assert!(
        activation >= before + time::Duration::seconds(59)
            && activation <= time::OffsetDateTime::now_utc() + time::Duration::seconds(61),
        "activation {activation} is not now + 60s"
    );
    assert_eq!(
        delayed_owm
            .attributes()
            .derivation_counter(VENDOR_ID_COSMIAN),
        Some(45)
    );
    Ok(())
}

/// Each refusal of `DeriveKey` NIST800-108-C with its KMIP reason: the request (length,
/// algorithm, object type, `KEK_S`), then each master key requirement (Active, sensitive,
/// `DeriveKey` usage, 256 bits).
#[tokio::test]
async fn test_hsm_derive_key_refusals() -> KResult<()> {
    let (kms, _hsm) = Box::pin(kms_with_given_fake_hsm(
        https_clap_config(),
        FakeHsm::new(false)
            .with_distribution()
            .with_flawed_master_keys(),
    ))
    .await?;
    let request = |base: &str| derive_request(base, KEK_S, b"payments", 1, None);
    let mut length_192 = request(MK_KEYSET)?;
    length_192.attributes.cryptographic_length = Some(192);
    let mut not_aes = request(MK_KEYSET)?;
    not_aes.attributes.cryptographic_algorithm = Some(CryptographicAlgorithm::RSA);
    let mut secret_data = request(MK_KEYSET)?;
    secret_data.object_type = ObjectType::SecretData;
    let mut no_kek = request(MK_KEYSET)?;
    assert!(
        no_kek
            .attributes
            .remove_wrapping_key_id(VENDOR_ID_COSMIAN)
            .is_some()
    );
    let cases = [
        (
            length_192,
            ErrorReason::Invalid_Attribute_Value,
            "Cryptographic Length of 128 or 256 bits",
        ),
        (
            not_aes,
            ErrorReason::Invalid_Attribute_Value,
            "NIST800-108-C derives AES keys",
        ),
        (
            secret_data,
            ErrorReason::Invalid_Object_Type,
            "NIST800-108-C derives a SymmetricKey",
        ),
        (
            no_kek,
            ErrorReason::Missing_Data,
            "requires the wrapping_key_id vendor attribute",
        ),
        (
            request("hsm::0::mk_expired")?,
            ErrorReason::Wrong_Key_Lifecycle_State,
            "base object state Deactivated is not accepted (must be Active)",
        ),
        (
            request("hsm::0::mk_plain")?,
            ErrorReason::Invalid_Object_Type,
            "the NIST800-108-C master key must be sensitive",
        ),
        (
            request("hsm::0::external_aes")?,
            ErrorReason::Incompatible_Cryptographic_Usage_Mask,
            "base object does not have DeriveKey usage mask",
        ),
        (
            request("hsm::0::mk_128")?,
            ErrorReason::Invalid_Object_Type,
            "master key must be an AES-256 symmetric key",
        ),
    ];
    for (request, reason, needle) in cases {
        let err = kms
            .derive_key(request, &UserId::from(ADMIN))
            .await
            .expect_err(needle);
        assert!(
            matches!(&err, KmsError::Kmip21Error(r, m) if *r == reason && m.contains(needle)),
            "expected {reason:?} `{needle}`, got {err:?}"
        );
    }
    Ok(())
}

/// A derived key destroyed and removed from the database keeps its counter: neither `DeriveKey`
/// nor Re-Key re-derives (resurrects) its material.
#[tokio::test]
async fn test_hsm_bound_destroyed_counter_is_never_reused() -> KResult<()> {
    let (kms, _hsm) = kms_with_distribution_hsm().await?;
    let admin = UserId::from(ADMIN);
    let dk_1 = derive(&kms, ADMIN, MK_KEYSET, KEK_S, 1, None).await?;
    let dk_2 = derive(&kms, ADMIN, MK_KEYSET, KEK_S, 2, None).await?;
    kms.revoke(
        Revoke {
            unique_identifier: Some(text_uid(&dk_2)),
            revocation_reason: RevocationReason {
                revocation_reason_code: RevocationReasonCode::Unspecified,
                revocation_message: None,
            },
            compromise_occurrence_date: None,
            cascade: true,
        },
        &admin,
    )
    .await?;
    kms.destroy(
        Destroy {
            unique_identifier: Some(text_uid(&dk_2)),
            remove: true,
            cascade: true,
            expected_object_type: None,
        },
        &admin,
    )
    .await?;
    assert!(kms.database.retrieve_object(&dk_2).await?.is_none());
    let err = derive(&kms, ADMIN, MK_KEYSET, KEK_S, 2, None)
        .await
        .expect_err("a removed key's counter must stay taken");
    assert!(err.to_string().contains(ALREADY_RESERVED), "{err}");
    let next = kms
        .rekey(
            ReKey {
                unique_identifier: Some(text_uid(&dk_1)),
                ..ReKey::default()
            },
            &admin,
        )
        .await?
        .unique_identifier
        .to_string();
    let owm = kms.database.retrieve_object(&next).await?.expect("stored");
    assert_eq!(
        owm.attributes().derivation_counter(VENDOR_ID_COSMIAN),
        Some(3),
        "Re-Key must skip the destroyed key's counter"
    );
    Ok(())
}

/// Re-Key renews a derived key up to the last counter, `u32::MAX`, then refuses.
#[tokio::test]
async fn test_hsm_bound_rekey_counter_exhaustion() -> KResult<()> {
    let (kms, _hsm) = kms_with_distribution_hsm().await?;
    let admin = UserId::from(ADMIN);
    let rekey = async |uid: &str| {
        kms.rekey(
            ReKey {
                unique_identifier: Some(text_uid(uid)),
                ..ReKey::default()
            },
            &admin,
        )
        .await
    };
    let dk = derive(&kms, ADMIN, MK_KEYSET, KEK_S, u32::MAX - 1, None).await?;
    let last = rekey(&dk).await?.unique_identifier.to_string();
    let owm = kms.database.retrieve_object(&last).await?.expect("stored");
    assert_eq!(
        owm.attributes().derivation_counter(VENDOR_ID_COSMIAN),
        Some(u32::MAX)
    );
    assert_refused(
        rekey(&last).await,
        "the derivation counter space (u32) of this key family is exhausted",
    );
    Ok(())
}

/// Scheduled rotation of an hsm-bound key with a Rotate Offset derives the next counter and
/// delays the replacement's activation by the offset, instead of failing every cycle.
#[tokio::test]
async fn test_hsm_bound_scheduled_rotation_honours_rotate_offset() -> KResult<()> {
    let (kms, _hsm) = kms_with_distribution_hsm().await?;
    let dk = derive(&kms, ADMIN, MK_KEYSET, KEK_S, 42, Some("dk-42")).await?;
    let owm = kms.database.retrieve_object(&dk).await?.expect("stored");
    let mut attributes = owm.attributes().clone();
    attributes.rotate_automatic = Some(true);
    attributes.rotate_interval = Some(60);
    attributes.rotate_offset = Some(3600);
    attributes.initial_date = Some(time::OffsetDateTime::now_utc() - time::Duration::hours(1));
    let tags = kms.database.retrieve_tags(&dk).await?;
    kms.database
        .update_object(&dk, owm.object(), &attributes, Some(&tags))
        .await?;

    run_auto_rotation(&kms).await;

    let old = kms.database.retrieve_object(&dk).await?.expect("stored");
    let Some(LinkedObjectIdentifier::TextString(successor)) =
        old.attributes().get_link(LinkType::ReplacementObjectLink)
    else {
        panic!("the scheduled rotation must replace the hsm-bound key");
    };
    let new = kms
        .database
        .retrieve_object(&successor)
        .await?
        .expect("stored");
    assert_eq!(new.state(), State::PreActive);
    assert!(
        new.attributes().activation_date.expect("activation date")
            > time::OffsetDateTime::now_utc() + time::Duration::minutes(59)
    );
    assert_eq!(
        new.attributes().derivation_counter(VENDOR_ID_COSMIAN),
        Some(43)
    );
    Ok(())
}

/// Import of a wrapped key into an HSM: the HSM, not the KMS, opens the blob, and the request
/// is checked first (Extractable, usage, unwrapping key requirements and slot).
#[tokio::test]
async fn test_hsm_import_orchestration() -> KResult<()> {
    let (kms, hsm) = kms_with_distribution_hsm().await?;
    let admin = UserId::from(ADMIN);
    let dk = derive(&kms, ADMIN, MK_KEYSET, KEK_S, 42, Some("dk-42")).await?;
    let exported = kms
        .export(
            Export {
                unique_identifier: Some(text_uid(&dk)),
                ..Export::default()
            },
            &admin,
        )
        .await?
        .object;
    let stored_blob = match exported.key_block()?.key_value.as_ref() {
        Some(KeyValue::ByteString(blob)) => blob.to_vec(),
        other => panic!("the exported DK must hold the wrapped blob, got {other:?}"),
    };

    let import = |target: &str, object: Object, attributes: Attributes| {
        kms.import(
            Import {
                unique_identifier: text_uid(target),
                object_type: ObjectType::SymmetricKey,
                replace_existing: None,
                key_wrap_type: Some(KeyWrapType::NotWrapped),
                attributes,
                object,
            },
            &admin,
        )
    };
    let renamed = |unwrapping: &str| {
        let mut object = exported.clone();
        if let Some(info) = object
            .key_block_mut()
            .ok()
            .and_then(|kb| kb.key_wrapping_data.as_mut())
            .and_then(|data| data.encryption_key_information.as_mut())
        {
            info.unique_identifier = text_uid(unwrapping);
        }
        object
    };

    // refusals never reach the HSM
    let request = |object: Object| Import {
        unique_identifier: text_uid("hsm::0::twin-x"),
        object_type: ObjectType::SymmetricKey,
        replace_existing: None,
        key_wrap_type: Some(KeyWrapType::NotWrapped),
        attributes: Attributes::default(),
        object,
    };
    for key_wrap_type in [None, Some(KeyWrapType::AsRegistered)] {
        assert_refused(
            kms.import(
                Import {
                    key_wrap_type,
                    ..request(exported.clone())
                },
                &admin,
            )
            .await,
            "Import into an HSM requires Key Wrap Type = Not Wrapped",
        );
    }
    assert_refused(
        kms.import(
            Import {
                replace_existing: Some(true),
                ..request(exported.clone())
            },
            &admin,
        )
        .await,
        "Replace Existing is not supported for an HSM target",
    );
    let mut unwrapped = exported.clone();
    unwrapped.key_block_mut()?.key_wrapping_data = None;
    assert_refused(
        kms.import(request(unwrapped), &admin).await,
        "the object is not wrapped, there is nothing to unwrap",
    );
    let mut rfc3394 = exported.clone();
    rfc3394
        .key_block_mut()?
        .key_wrapping_data
        .as_mut()
        .and_then(|data| data.encryption_key_information.as_mut())
        .expect("wrapped")
        .cryptographic_parameters = Some(CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::NISTKeyWrap),
        ..CryptographicParameters::default()
    });
    let mut ttlv = exported.clone();
    ttlv.key_block_mut()?
        .key_wrapping_data
        .as_mut()
        .expect("wrapped")
        .encoding_option = Some(EncodingOption::TTLVEncoding);
    for object in [rfc3394, ttlv] {
        assert_refused(
            kms.import(request(object), &admin).await,
            "Import into an HSM unwraps AES-KWP blobs with No Encoding only",
        );
    }
    // the HSM opens the blob with the unwrapping key: Decrypt on it is required
    let outsider_key = kms
        .create(
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                None,
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?,
            &UserId::from(OUTSIDER),
        )
        .await?
        .unique_identifier
        .to_string();
    let err = import(
        "hsm::0::twin-x",
        renamed(&outsider_key),
        Attributes::default(),
    )
    .await
    .expect_err("no Decrypt grant on the unwrapping key");
    assert!(
        matches!(&err, KmsError::Unauthorized(m)
            if m.contains(&format!("does not have the permission to unwrap with the key {outsider_key}"))),
        "{err:?}"
    );
    assert_refused(
        import(
            "hsm::0::twin-x",
            exported.clone(),
            Attributes {
                extractable: Some(true),
                ..Attributes::default()
            },
        )
        .await,
        "Extractable=true",
    );
    assert_refused(
        import(
            "hsm::0::twin-x",
            exported.clone(),
            Attributes {
                cryptographic_usage_mask: Some(CryptographicUsageMask::Authenticate),
                ..Attributes::default()
            },
        )
        .await,
        "no HSM key usage",
    );
    assert_refused(
        import(
            "hsm::0::twin-x",
            renamed("hsm::0::bad_kek"),
            Attributes::default(),
        )
        .await,
        "CKA_DECRYPT",
    );
    assert_refused(
        import(
            "hsm::0::twin-x",
            renamed("hsm::1::kek_s"),
            Attributes::default(),
        )
        .await,
        "same HSM slot",
    );
    assert!(hsm.unwraps.lock().expect("lock").is_empty());

    // the HSM unwraps the stored blob under KEK_S, with the usage of the request
    assert_eq!(
        import("hsm::0::twin", exported.clone(), Attributes::default())
            .await?
            .unique_identifier
            .to_string(),
        "hsm::0::twin"
    );
    let unwraps = hsm.unwraps.lock().expect("lock");
    let [call] = unwraps.as_slice() else {
        panic!("exactly one C_UnwrapKey expected, got {}", unwraps.len());
    };
    assert_eq!(call.key_id, b"twin");
    assert_eq!(call.unwrapping_key_id, b"kek_s");
    assert_eq!(call.wrapped, stored_blob);
    assert_eq!(call.usage, KeyUsageFlags::ENCRYPT | KeyUsageFlags::DECRYPT);
    Ok(())
}

/// On an HSM without key templates (every model but Kryoptic and Proteccio) the KMS refuses the
/// derive-only master key, NIST800-108-C derivation and wrapped import, although the HSM would
/// perform them.
#[tokio::test]
async fn test_hsm_key_distribution_refused_without_key_templates() -> KResult<()> {
    const NO_TEMPLATES: &str = "does not support CKA_DERIVE_TEMPLATE/CKA_UNWRAP_TEMPLATE";
    let admin = UserId::from(ADMIN);

    // a real wrapped blob, from an HSM that supports key distribution
    let (source, _) = kms_with_distribution_hsm().await?;
    let dk = derive(&source, ADMIN, MK_KEYSET, KEK_S, 42, Some("dk-42")).await?;
    let exported = source
        .export(
            Export {
                unique_identifier: Some(text_uid(&dk)),
                ..Export::default()
            },
            &admin,
        )
        .await?
        .object;

    let (kms, hsm) = Box::pin(kms_with_given_fake_hsm(
        https_clap_config(),
        FakeHsm::new(false)
            .with_distribution()
            .without_key_templates(),
    ))
    .await?;

    let mut create = symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        Some(UniqueIdentifier::TextString("hsm::0::mk-new".to_owned())),
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        true,
        None,
    )?;
    create.attributes.cryptographic_usage_mask = Some(CryptographicUsageMask::DeriveKey);
    // This fake cannot create a derive-only key (`create_key_with_usage` is unsupported), so it
    // refuses the request even when the templates gate is open: this assertion alone does not
    // prove the gate. The real-HSM `test_hsm_key_distribution_unsupported` covers that path.
    assert_refused(kms.create(create, &admin).await, NO_TEMPLATES);

    assert_refused(
        derive(&kms, ADMIN, MK_KEYSET, KEK_S, 7, None).await,
        NO_TEMPLATES,
    );

    assert_refused(
        kms.import(
            Import {
                unique_identifier: text_uid("hsm::0::twin"),
                object_type: ObjectType::SymmetricKey,
                replace_existing: None,
                key_wrap_type: Some(KeyWrapType::NotWrapped),
                attributes: Attributes::default(),
                object: exported,
            },
            &admin,
        )
        .await,
        NO_TEMPLATES,
    );
    assert!(
        hsm.unwraps.lock().expect("lock").is_empty(),
        "no C_UnwrapKey may reach the HSM"
    );
    Ok(())
}
