//! HSS/LMS key pairs generated and kept in an HSM (issue #1890), without a real HSM.
//!
//! `HssHsm` plays a PKCS#11 3.1 token with `CKM_HSS`: it serves the RFC 8554 Test Case 1
//! public key, "signs" the Test Case 1 message with its known signature, counts the remaining
//! one-time keys (`CKA_HSS_KEYS_REMAINING`) and refuses to sign once they are used up
//! (`CKR_KEY_EXHAUSTED`). It is wrapped by the real [`HsmStore`], so `CreateKeyPair`, the
//! sensitive stubs, Usage Limits and the signing algorithm resolution run as in production.
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use async_trait::async_trait;
use cosmian_kms_interfaces::{
    CryptoAlgorithm, EncryptedContent, HSM, HsmKeyAlgorithm, HsmKeyPairIds, HsmKeypairAlgorithm,
    HsmObject, HsmObjectFilter, HsmStore, HssKeyState, HssParameters, InterfaceError,
    InterfaceResult, KeyMaterial, KeyMetadata, KeyType, RotationSchedule, SigningAlgorithm,
    SigningKeyMetadata,
};
use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, ErrorReason},
        kmip_2_1::{
            extra::{
                hss::VENDOR_ATTR_HSS_PARAMETERS,
                tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
            },
            kmip_operations::{CreateKeyPair, GetAttributes, Sign, SignatureVerify},
            kmip_types::{
                CryptographicAlgorithm, UniqueIdentifier, UsageLimitsUnit, ValidityIndicator,
            },
            requests::create_hss_lms_key_pair_request,
        },
    },
    cosmian_kms_crypto::kat_vectors::hss_lms_verify_groups,
};
use time::Date;
use zeroize::Zeroizing;

use crate::{
    core::KMS,
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::test_utils::{https_clap_config, test_kms_with_config},
};

const ADMIN: &str = "hsm.admin@acme.com";
const TC1: &str = "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8,LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8";

/// RFC 8554 Appendix F Test Case 1: public key, message and signature.
struct Kat {
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn kat() -> KResult<Kat> {
    let group = hss_lms_verify_groups()?
        .into_iter()
        .find(|g| g.parameter_set == "HSS L=2 Test Case 1")
        .ok_or_else(|| KmsError::ServerError("no RFC 8554 Test Case 1".to_owned()))?;
    let test = group
        .tests
        .into_iter()
        .find(|t| t.valid)
        .ok_or_else(|| KmsError::ServerError("no valid Test Case 1 signature".to_owned()))?;
    Ok(Kat {
        public_key: group.public_key,
        message: test.msg,
        signature: test.sig,
    })
}

struct FakeHssKey {
    private: bool,
    parameters: HssParameters,
    remaining: u64,
}

struct HssHsm {
    kat: Kat,
    keys: Mutex<HashMap<Vec<u8>, FakeHssKey>>,
    /// One-time keys of a new key pair.
    capacity: u64,
    /// `sensitive` of the last `create_keypair`.
    created_sensitive: Mutex<Option<bool>>,
}

impl HssHsm {
    fn keys(&self) -> MutexGuard<'_, HashMap<Vec<u8>, FakeHssKey>> {
        self.keys.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn remaining(&self, id: &str) -> Option<u64> {
        self.keys().get(id.as_bytes()).map(|key| key.remaining)
    }
}

fn not_supported<T>() -> InterfaceResult<T> {
    Err(InterfaceError::NotSupported("HSS fake HSM".to_owned()))
}

fn key_type(key: &FakeHssKey) -> KeyType {
    if key.private {
        KeyType::HssPrivateKey
    } else {
        KeyType::HssPublicKey
    }
}

#[async_trait]
impl HSM for HssHsm {
    async fn get_available_slot_list(&self) -> InterfaceResult<Vec<usize>> {
        Ok(vec![0])
    }

    async fn get_supported_algorithms(
        &self,
        _slot_id: usize,
    ) -> InterfaceResult<Vec<CryptoAlgorithm>> {
        Ok(Vec::new())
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
        ids: HsmKeyPairIds<'a>,
        algorithm: HsmKeypairAlgorithm,
        _key_length_in_bits: usize,
        sensitive: bool,
        _tags: &'a HashSet<String>,
    ) -> InterfaceResult<()> {
        let HsmKeypairAlgorithm::Hss(parameters) = algorithm else {
            return not_supported();
        };
        *self
            .created_sensitive
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(sensitive);
        let mut keys = self.keys();
        for (id, private) in [(ids.private, true), (ids.public, false)] {
            keys.insert(
                id.to_vec(),
                FakeHssKey {
                    private,
                    parameters,
                    remaining: self.capacity,
                },
            );
        }
        Ok(())
    }

    async fn export(
        &self,
        _slot_id: usize,
        object_id: &[u8],
    ) -> InterfaceResult<Option<HsmObject>> {
        let private = self.keys().get(object_id).map(|key| key.private);
        match private {
            // as the PKCS#11 session: the stateful private key never leaves the HSM
            Some(true) => Err(InterfaceError::Sensitive("HSS private key".to_owned())),
            Some(false) => Ok(Some(HsmObject::new(
                KeyMaterial::HssPublicKey(self.kat.public_key.clone()),
                String::from_utf8_lossy(object_id).into_owned(),
                HashSet::new(),
            ))),
            None => Ok(None),
        }
    }

    async fn delete(&self, _slot_id: usize, object_id: &[u8]) -> InterfaceResult<()> {
        self.keys().remove(object_id);
        Ok(())
    }

    async fn find(
        &self,
        _slot_id: usize,
        _object_filter: HsmObjectFilter,
    ) -> InterfaceResult<Vec<Vec<u8>>> {
        Ok(self.keys().keys().cloned().collect())
    }

    async fn encrypt<'a>(
        &'a self,
        _slot_id: usize,
        _key_id: &'a [u8],
        _algorithm: CryptoAlgorithm,
        _data: &'a [u8],
        _iv_counter_nonce: &'a [u8],
    ) -> InterfaceResult<EncryptedContent> {
        not_supported()
    }

    async fn decrypt(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
        _algorithm: CryptoAlgorithm,
        _data: &[u8],
    ) -> InterfaceResult<Zeroizing<Vec<u8>>> {
        not_supported()
    }

    async fn get_key_type(
        &self,
        _slot_id: usize,
        key_id: &[u8],
    ) -> InterfaceResult<Option<KeyType>> {
        Ok(self.keys().get(key_id).map(key_type))
    }

    async fn get_key_metadata(
        &self,
        _slot_id: usize,
        key_id: &[u8],
    ) -> InterfaceResult<Option<KeyMetadata>> {
        let id = String::from_utf8_lossy(key_id).into_owned();
        Ok(self.keys().get(key_id).map(|key| KeyMetadata {
            rotation_schedule: None,
            key_type: key_type(key),
            key_length_in_bits: 256,
            sensitive: key.private,
            id: id.clone(),
            label: id,
            tags: HashSet::new(),
            curve: None,
            start_date: None,
            end_date: None,
            rotate_name: None,
            rotate_generation: None,
            usage: None,
            hss: key.private.then_some(HssKeyState {
                parameters: key.parameters,
                keys_remaining: Some(key.remaining),
            }),
        }))
    }

    async fn sign_with_metadata(
        &self,
        _slot_id: usize,
        key_id: &[u8],
        resolve_algorithm: Box<
            dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
                + Send
                + Sync
                + 'static,
        >,
        data: &[u8],
    ) -> InterfaceResult<Vec<u8>> {
        let mut keys = self.keys();
        let key = keys
            .get_mut(key_id)
            .filter(|key| key.private)
            .ok_or_else(|| InterfaceError::Default("no HSS private key".to_owned()))?;
        let algorithm = resolve_algorithm(&SigningKeyMetadata {
            key_type: KeyType::HssPrivateKey,
            curve: None,
        })?;
        if algorithm != SigningAlgorithm::Hss {
            return Err(InterfaceError::InvalidRequest(format!("{algorithm:?}")));
        }
        if key.remaining == 0 {
            return Err(InterfaceError::KeyExhausted("CKR_KEY_EXHAUSTED".to_owned()));
        }
        if data != self.kat.message {
            return not_supported();
        }
        key.remaining -= 1;
        Ok(self.kat.signature.clone())
    }

    async fn verify_with_metadata(
        &self,
        _slot_id: usize,
        key_id: &[u8],
        resolve_algorithm: Box<
            dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
                + Send
                + Sync
                + 'static,
        >,
        data: &[u8],
        signature: &[u8],
    ) -> InterfaceResult<bool> {
        let key_type = self
            .keys()
            .get(key_id)
            .map(key_type)
            .ok_or_else(|| InterfaceError::Default("unknown key".to_owned()))?;
        resolve_algorithm(&SigningKeyMetadata {
            key_type,
            curve: None,
        })?;
        Ok(data == self.kat.message && signature == self.kat.signature)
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
        _start: Option<Date>,
        _end: Option<Date>,
    ) -> InterfaceResult<()> {
        Ok(())
    }

    async fn set_key_rotation_schedule(
        &self,
        _slot_id: usize,
        _key_id: &[u8],
        _schedule: RotationSchedule,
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

    fn hsm_lib(&self) -> Option<&dyn std::any::Any> {
        None
    }
}

/// KMS on a fresh `SQLite` database with an empty [`HssHsm`] of `capacity` one-time keys per
/// key pair mounted under `hsm`.
async fn kms_with_hss_hsm(capacity: u64) -> KResult<(Arc<KMS>, Arc<HssHsm>)> {
    let kms = Box::pin(test_kms_with_config(https_clap_config())).await?;
    let hsm = Arc::new(HssHsm {
        kat: kat()?,
        keys: Mutex::new(HashMap::new()),
        capacity,
        created_sensitive: Mutex::new(None),
    });
    let store = HsmStore::new(hsm.clone(), &[ADMIN.to_owned()], kms.vendor_id(), "hsm");
    kms.database
        .register_objects_store("hsm", Arc::new(store.clone()))
        .await;
    kms.register_crypto_oracle("hsm", Box::new(store)).await;
    Ok((kms, hsm))
}

fn admin() -> UserId {
    UserId::from(ADMIN)
}

fn uid(id: &str) -> UniqueIdentifier {
    UniqueIdentifier::TextString(id.to_owned())
}

fn tc1_request(private_key_id: &str) -> KResult<CreateKeyPair> {
    let parameters: HssParameters = TC1.parse()?;
    Ok(create_hss_lms_key_pair_request(
        VENDOR_ID_COSMIAN,
        uid(private_key_id),
        EMPTY_TAGS,
        &parameters,
    )?)
}

fn reason<T: std::fmt::Debug>(result: KResult<T>) -> ErrorReason {
    match result {
        Err(KmsError::Kmip21Error(reason, _)) => reason,
        other => panic!("expected a KMIP error, got {other:?}"),
    }
}

async fn sign(kms: &KMS, id: &str, data: Option<&[u8]>, digest: Option<&[u8]>) -> KResult<Vec<u8>> {
    Ok(kms
        .sign(
            Sign {
                unique_identifier: Some(uid(id)),
                data: data.map(|d| d.to_vec().into()),
                digested_data: digest.map(<[u8]>::to_vec),
                ..Sign::default()
            },
            &admin(),
        )
        .await?
        .signature_data
        .unwrap_or_default())
}

async fn verify(kms: &KMS, id: &str, data: &[u8], signature: &[u8]) -> KResult<ValidityIndicator> {
    kms.signature_verify(
        SignatureVerify {
            unique_identifier: Some(uid(id)),
            data: Some(data.to_vec()),
            signature_data: Some(signature.to_vec()),
            ..SignatureVerify::default()
        },
        &admin(),
    )
    .await?
    .validity_indicator
    .ok_or_else(|| KmsError::ServerError("no validity indicator".to_owned()))
}

/// The Usage Limits Count the KMS reports for `id`, read from the HSM.
async fn usage_count(kms: &KMS, id: &str) -> KResult<Option<i64>> {
    let attributes = kms
        .get_attributes(
            GetAttributes {
                unique_identifier: Some(uid(id)),
                attribute_reference: None,
            },
            &admin(),
        )
        .await?
        .attributes;
    Ok(attributes.usage_limits.and_then(|l| l.usage_limits_count))
}

/// The key pair is generated by the HSM, sensitive, with the Test Case 1 parameters; it signs
/// and verifies there, and each signature uses up one of the reported Usage Limits.
#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a panic is the failure signal"
)]
async fn hss_key_pair_is_generated_and_used_in_the_hsm() -> KResult<()> {
    let (kms, hsm) = kms_with_hss_hsm(1000).await?;
    let response = kms
        .create_key_pair(tc1_request("hsm::0::hss")?, &admin())
        .await?;
    assert_eq!(response.private_key_unique_identifier, uid("hsm::0::hss"));
    assert_eq!(response.public_key_unique_identifier, uid("hsm::0::hss_pk"));
    assert_eq!(
        *hsm.created_sensitive
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        Some(true)
    );
    assert_eq!(
        hsm.keys().get(b"hss".as_slice()).map(|key| key.parameters),
        Some(TC1.parse()?)
    );

    let attributes = kms
        .get_attributes(
            GetAttributes {
                unique_identifier: Some(uid("hsm::0::hss")),
                attribute_reference: None,
            },
            &admin(),
        )
        .await?
        .attributes;
    assert_eq!(
        attributes.cryptographic_algorithm,
        Some(CryptographicAlgorithm::HSS_LMS)
    );
    assert_eq!(attributes.sensitive, Some(true));
    let limits = attributes.usage_limits.expect("Usage Limits");
    assert_eq!(limits.usage_limits_unit, UsageLimitsUnit::Object);
    assert_eq!(limits.usage_limits_total, 1024);
    assert_eq!(limits.usage_limits_count, Some(1000));

    let kat = kat()?;
    let signature = sign(&kms, "hsm::0::hss", Some(&kat.message), None).await?;
    assert_eq!(signature, kat.signature);
    assert_eq!(usage_count(&kms, "hsm::0::hss").await?, Some(999));
    assert_eq!(hsm.remaining("hss"), Some(999));
    assert_eq!(
        verify(&kms, "hsm::0::hss_pk", &kat.message, &signature).await?,
        ValidityIndicator::Valid
    );
    assert_eq!(
        verify(&kms, "hsm::0::hss_pk", b"tampered", &signature).await?,
        ValidityIndicator::Invalid
    );

    // HSS signs the message itself: a digest is refused without using a one-time key
    let digest = sign(&kms, "hsm::0::hss", None, Some(&[0; 32])).await;
    assert_eq!(reason(digest), ErrorReason::Invalid_Field);
    assert_eq!(usage_count(&kms, "hsm::0::hss").await?, Some(999));
    Ok(())
}

/// A key with no one-time key left is refused with `Permission_Denied`, as an exhausted Usage
/// Limits.
#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a panic is the failure signal"
)]
async fn exhausted_hss_key_is_permission_denied() -> KResult<()> {
    let (kms, _hsm) = kms_with_hss_hsm(1).await?;
    kms.create_key_pair(tc1_request("hsm::0::last")?, &admin())
        .await?;
    let kat = kat()?;
    sign(&kms, "hsm::0::last", Some(&kat.message), None).await?;
    assert_eq!(usage_count(&kms, "hsm::0::last").await?, Some(0));
    let exhausted = sign(&kms, "hsm::0::last", Some(&kat.message), None).await;
    assert_eq!(reason(exhausted), ErrorReason::Permission_Denied);
    Ok(())
}

/// Software HSS keys and invalid HSM requests are refused before anything is generated.
#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a panic is the failure signal"
)]
async fn invalid_hss_key_pair_requests_are_refused() -> KResult<()> {
    let (kms, hsm) = kms_with_hss_hsm(10).await?;
    let software = kms.create_key_pair(tc1_request("soft")?, &admin()).await;
    assert_eq!(reason(software), ErrorReason::Feature_Not_Supported);

    let mut not_sensitive = tc1_request("hsm::0::a")?;
    if let Some(private) = not_sensitive.private_key_attributes.as_mut() {
        private.sensitive = Some(false);
    }
    let mut no_parameters = tc1_request("hsm::0::b")?;
    if let Some(common) = no_parameters.common_attributes.as_mut() {
        common.remove_vendor_attribute(VENDOR_ID_COSMIAN, VENDOR_ATTR_HSS_PARAMETERS);
    }
    let mut wrong_length = tc1_request("hsm::0::c")?;
    for attributes in [
        wrong_length.common_attributes.as_mut(),
        wrong_length.private_key_attributes.as_mut(),
        wrong_length.public_key_attributes.as_mut(),
    ]
    .into_iter()
    .flatten()
    {
        attributes.cryptographic_length = Some(192);
    }
    let mut encrypt_mask = tc1_request("hsm::0::d")?;
    if let Some(public) = encrypt_mask.public_key_attributes.as_mut() {
        public.cryptographic_usage_mask = Some(CryptographicUsageMask::Encrypt);
    }
    for (name, request) in [
        ("not sensitive", Box::new(not_sensitive)),
        ("no parameters", Box::new(no_parameters)),
        ("wrong length", Box::new(wrong_length)),
        ("encrypt mask", Box::new(encrypt_mask)),
    ] {
        let result = kms.create_key_pair(*request, &admin()).await;
        assert_eq!(reason(result), ErrorReason::Invalid_Attribute, "{name}");
    }
    assert!(hsm.keys().is_empty(), "nothing reached the HSM");
    Ok(())
}
