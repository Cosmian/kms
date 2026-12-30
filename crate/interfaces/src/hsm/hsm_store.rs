//! `HsmStore` — a single adapter that implements both `ObjectsStore` and `CryptoOracle`
//! for Hardware Security Module backends.  It consolidates what was previously two separate
//! types (`HsmStore` and `HsmCryptoOracle`) that always wrapped the same `Arc<dyn HSM>`.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use KmipKeyMaterial::TransparentRSAPublicKey;
use async_trait::async_trait;
use cosmian_kmip::{
    SafeBigInt,
    kmip_0::kmip_types::{CryptographicUsageMask, State},
    kmip_2_1::{
        extra::{
            VENDOR_ATTR_HSM_LABEL,
            tagging::{
                SYSTEM_TAG_PRIVATE_KEY, SYSTEM_TAG_PUBLIC_KEY, SYSTEM_TAG_SYMMETRIC_KEY,
                VENDOR_ATTR_TAG,
            },
        },
        kmip_attributes::Attributes,
        kmip_data_structures::{KeyBlock, KeyMaterial as KmipKeyMaterial, KeyValue},
        kmip_objects::{Object, ObjectType, PrivateKey, PublicKey, SymmetricKey},
        kmip_types::{
            CryptographicAlgorithm, CryptographicDomainParameters, KeyFormatType, RecommendedCurve,
            RotateName, RotateNameType, UsageLimits, UsageLimitsUnit, VendorAttributeValue,
        },
    },
};
use cosmian_logger::{debug, error, trace, warn};
use num_bigint_dig::{BigInt, Sign};
use zeroize::Zeroizing;

use crate::{
    AtomicOperation, CryptoAlgorithm, CryptoOracle, DestroyedFilter, EcCurve, EcdhRewrap,
    FindOptions, HSM, HsmKeyAlgorithm, HsmKeyPairIds, HsmKeypairAlgorithm, HsmObject,
    HsmObjectFilter, InterfaceError, InterfaceResult, KeyInventoryBucket, KeyMaterial, KeyType,
    KeyWrapAlgorithm, MacAlgorithm, MacKeyMetadata, ObjectWithMetadata, ObjectsStore,
    RotationSchedule, RsaOaepRewrap, SigningAlgorithm, SigningKeyMetadata, Sp800108Derivation,
    UserId,
    crypto_oracle::{EncryptedContent, HssKeyState, KeyMetadata, KeyProvenance, KeyUsageFlags},
};

/// Key pair kinds an HSM can create, for the error of an unrecognized algorithm.
#[cfg(not(feature = "non-fips"))]
const SUPPORTED_HSM_KEYPAIRS: &str =
    "RSA and elliptic-curve (EC/ECDSA/ECDH, Ed25519, Ed448) key pairs";
#[cfg(feature = "non-fips")]
const SUPPORTED_HSM_KEYPAIRS: &str = "RSA, elliptic-curve (EC/ECDSA/ECDH, secp256k1, secp192k1, \
                                      Ed25519, Ed448, X25519) and HSS/LMS key pairs";

/// Map an `EcCurve` (HSM interface curve enum) to the corresponding KMIP `RecommendedCurve`.
/// FIPS-approved NIST prime curves and the Edwards curves (`EdDSA`) are always covered; the
/// secp256k1/secp192k1 and Montgomery (X25519 ECDH, issue #1157) curves require `non-fips`.
const fn ec_curve_to_recommended_curve(curve: EcCurve) -> RecommendedCurve {
    match curve {
        EcCurve::P224 => RecommendedCurve::P224,
        EcCurve::P256 => RecommendedCurve::P256,
        EcCurve::P384 => RecommendedCurve::P384,
        EcCurve::P521 => RecommendedCurve::P521,
        #[cfg(feature = "non-fips")]
        EcCurve::Secp256k1 => RecommendedCurve::SECP256K1,
        #[cfg(feature = "non-fips")]
        EcCurve::Secp192k1 => RecommendedCurve::SECP192K1,
        EcCurve::Ed25519 => RecommendedCurve::CURVEED25519,
        EcCurve::Ed448 => RecommendedCurve::CURVEED448,
        #[cfg(feature = "non-fips")]
        EcCurve::X25519 => RecommendedCurve::CURVE25519,
    }
}

const fn ec_curve_to_algorithm(curve: EcCurve) -> CryptographicAlgorithm {
    match curve {
        EcCurve::P224 | EcCurve::P256 | EcCurve::P384 | EcCurve::P521 => CryptographicAlgorithm::EC,
        #[cfg(feature = "non-fips")]
        EcCurve::Secp256k1 => CryptographicAlgorithm::EC,
        #[cfg(feature = "non-fips")]
        EcCurve::Secp192k1 => CryptographicAlgorithm::EC,
        EcCurve::Ed25519 => CryptographicAlgorithm::Ed25519,
        EcCurve::Ed448 => CryptographicAlgorithm::Ed448,
        #[cfg(feature = "non-fips")]
        EcCurve::X25519 => CryptographicAlgorithm::ECDH,
    }
}

/// X25519 keys are ECDH-only (non-FIPS); every other curve signs.
#[cfg(feature = "non-fips")]
const fn is_x25519(curve: Option<EcCurve>) -> bool {
    matches!(curve, Some(EcCurve::X25519))
}

/// X25519 is not available in FIPS builds.
#[cfg(not(feature = "non-fips"))]
const fn is_x25519(_curve: Option<EcCurve>) -> bool {
    false
}

fn ec_curve_to_usage_mask(
    curve: Option<EcCurve>,
    object_type: ObjectType,
) -> CryptographicUsageMask {
    if is_x25519(curve) {
        CryptographicUsageMask::DeriveKey
    } else if object_type == ObjectType::PublicKey {
        CryptographicUsageMask::Verify
    } else {
        CryptographicUsageMask::Sign
    }
}

const fn ec_domain_parameters_for_curve(curve: EcCurve) -> CryptographicDomainParameters {
    CryptographicDomainParameters {
        qlength: None,
        recommended_curve: Some(ec_curve_to_recommended_curve(curve)),
    }
}

fn ec_algorithm(curve: Option<EcCurve>) -> CryptographicAlgorithm {
    curve.map_or(CryptographicAlgorithm::EC, ec_curve_to_algorithm)
}

fn ec_key_format_type(object_type: ObjectType) -> KeyFormatType {
    if object_type == ObjectType::PublicKey {
        KeyFormatType::TransparentECPublicKey
    } else {
        KeyFormatType::TransparentECPrivateKey
    }
}

/// A single adapter that wraps an `Arc<dyn HSM>` and implements both [`ObjectsStore`] and
/// [`CryptoOracle`].  Callers can [`Clone`] the backend cheaply (only the inner `Arc` is
/// cloned) to register it in both the object-store and crypto-oracle maps.
#[derive(Clone)]
pub struct HsmStore {
    hsm: Arc<dyn HSM + Send + Sync>,
    hsm_admin: Vec<String>,
    vendor_id: String,
    /// UID routing prefix, e.g. `"hsm"`, `"hsm1"`, `"hsm2"`.
    prefix: String,
    key_encryption_key: Option<String>,
}

impl HsmStore {
    pub fn new(
        hsm: Arc<dyn HSM + Send + Sync>,
        hsm_admin: &[String],
        vendor_id: &str,
        prefix: &str,
    ) -> Self {
        Self {
            hsm,
            hsm_admin: hsm_admin.to_owned(),
            vendor_id: vendor_id.to_owned(),
            prefix: prefix.to_owned(),
            key_encryption_key: None,
        }
    }

    /// Configure the HSM key whose provenance must be verified immediately after creation.
    ///
    /// If verification fails, the key remains in the HSM for operator cleanup.
    #[must_use]
    pub fn with_key_encryption_key(mut self, uid: Option<&str>) -> Self {
        self.key_encryption_key = uid.map(str::to_owned);
        self
    }

    async fn ensure_configured_kek_provenance(
        &self,
        uid: &str,
        slot_id: usize,
        key_id: &[u8],
    ) -> InterfaceResult<()> {
        if self.key_encryption_key.as_deref() != Some(uid) {
            return Ok(());
        }
        let provenance = self
            .hsm
            .get_key_provenance(slot_id, key_id)
            .await
            .map_err(|error| {
                InterfaceError::Default(format!(
                    "key_encryption_key {uid}: cannot verify provenance after creation: {error}; \
                     the key was left in the HSM for operator cleanup"
                ))
            })?
            .ok_or_else(|| {
                InterfaceError::Default(format!(
                    "key_encryption_key {uid}: the HSM did not return provenance after creation; \
                     the key was left in the HSM for operator cleanup"
                ))
            })?;
        let violations = provenance.violations();
        if !violations.is_empty() {
            return Err(InterfaceError::Default(format!(
                "key_encryption_key {uid} does not meet the HSM custody requirements: {}. \
                 The key was left in the HSM for operator cleanup",
                violations.join("; ")
            )));
        }
        Ok(())
    }

    /// Returns `true` if `user` is an HSM admin.
    /// Wildcard `"*"` grants access to every user.
    fn is_admin(&self, user: &str) -> bool {
        self.hsm_admin.iter().any(|a| a == "*" || a == user)
    }

    /// The state and attributes of a key read from its PKCS#11 attributes, without the key
    /// material.
    fn metadata_state(&self, meta: &KeyMetadata) -> (State, Attributes) {
        let mut attrs = build_sensitive_stub_attributes(meta);
        set_hsm_label(&mut attrs, &self.vendor_id, meta);
        let (start, end) = meta.validity();
        (state_from_validity(start, end, today_utc()), attrs)
    }

    /// Returns the name to use as the owner of HSM objects.
    /// Picks the first non-wildcard admin, falling back to `"admin"`.
    fn owner_name(&self) -> &str {
        self.hsm_admin
            .iter()
            .find(|a| a.as_str() != "*")
            .map_or("admin", String::as_str)
    }

    /// Write the Activation/Deactivation Dates a `Create`/`CreateKeyPair` request carries into
    /// the freshly generated key(s) of `key_ids`, when the HSM can store them.
    ///
    /// A key must never exist without the dates it was asked for: when the write fails the
    /// generated keys are deleted and the write error is returned.
    async fn write_requested_validity(
        &self,
        slot_id: usize,
        key_ids: &[&str],
        attributes: &Attributes,
    ) -> InterfaceResult<()> {
        if (attributes.activation_date.is_none() && attributes.deactivation_date.is_none())
            || !self.hsm.supports_key_dates()
        {
            return Ok(());
        }
        let now = time::OffsetDateTime::now_utc();
        // An absent `CKA_START_DATE` already reads as Active: skip the extra token write for the
        // `activation_date = now` the PKCS#11 provider and CNG always send.
        let start = attributes
            .activation_date
            .map(|t| activation_day(t, now))
            .filter(|day| *day > now.date());
        let end = attributes.deactivation_date.map(deactivation_day);
        if start.is_none() && end.is_none() {
            return Ok(());
        }
        for key_id in key_ids {
            if let Err(e) = self
                .hsm
                .set_key_validity_dates(slot_id, key_id.as_bytes(), start, end)
                .await
            {
                for key_id in key_ids {
                    if let Err(delete_error) = self.hsm.delete(slot_id, key_id.as_bytes()).await {
                        warn!(
                            "Failed deleting HSM key {key_id} after its validity dates could not \
                             be written: {delete_error}"
                        );
                    }
                }
                return Err(e);
            }
        }
        Ok(())
    }

    /// Return at most `options.limit` HSM keys matching the search. With
    /// `options.hsm_granted_uids`, only those keys are looked up, so the work is bounded by the
    /// caller's grants and the requested page instead of the number of keys on the device.
    async fn find_matching(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        vendor_id: &str,
        options: &FindOptions,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        let mut uids = Vec::new();
        // HSM keys are never destroyed: a destroyed-only listing matches none of them.
        let limit = if state.is_none() && options.destroyed == DestroyedFilter::Only {
            0
        } else {
            options.limit.unwrap_or(usize::MAX)
        };
        if limit == 0 {
            return Ok(uids);
        }
        // The HSM keeps no Date attributes besides its validity dates: answering without the
        // range would return keys outside it.
        if !options.date_ranges.is_empty() {
            debug!("Unsupported attribute for HSMs: date ranges");
            return Ok(uids);
        }
        let mut search_attributes = researched_attributes.cloned().unwrap_or_else(|| {
            debug!("No researched_attributes provided. Defaulting to empty filter attributes");
            Attributes::default()
        });
        if let Err(e) = check_basic_compatibility(vendor_id, &search_attributes, state) {
            debug!("{e}");
            return Ok(uids);
        }
        let object_filter = match HsmObjectFilter::try_from(&search_attributes) {
            Ok(object_filter) => object_filter,
            Err(e) => {
                debug!("HSM find: incompatible filter, skipping HSM search: {e}");
                return Ok(uids);
            }
        };
        let metadata_filter = metadata_filter(&search_attributes, vendor_id);
        let key_size_filter = search_attributes.get_cryptographic_length();
        let requested_tags = search_attributes.get_tags(vendor_id);
        let rotate_name_filter = search_attributes.rotate_name.take();
        let key_id_filter = match search_attributes.unique_identifier {
            Some(unique_identifier) => {
                let Some(str) = unique_identifier.as_str() else {
                    return Ok(uids);
                };
                Some(str.to_owned())
            }
            None => None,
        };
        let today = time::OffsetDateTime::now_utc().date();
        // Lifecycle state derived from the validity dates stored in the HSM.
        let state_of = |meta: Option<&KeyMetadata>| {
            meta.map_or(State::Active, |meta| {
                let (start, end) = meta.validity();
                state_from_validity(start, end, today)
            })
        };
        let wanted = |uid: &str, meta: Option<&KeyMetadata>| {
            state.is_none_or(|wanted_state| state_of(meta) == wanted_state)
                && key_id_filter
                    .as_ref()
                    .is_none_or(|wanted_id| uid == wanted_id)
                && (requested_tags.is_empty()
                    || meta.is_some_and(|m| requested_tags.is_subset(&m.tags)))
                && key_size_filter
                    .is_none_or(|size| meta.is_some_and(|m| m.key_length_in_bits == size))
                && metadata_filter.as_ref().is_none_or(|wanted| {
                    meta.is_some_and(|m| metadata_matches(wanted, vendor_id, m))
                })
                && rotate_name_filter.as_ref().is_none_or(|rn| {
                    // HSM keys only ever carry an `UninterpretedTextString` rotate name; a
                    // type-only filter matches every named key (KMIP 2.1 §6.1.28).
                    let stored = meta.and_then(|m| m.rotate_name.as_deref());
                    rn.rotate_name_type == RotateNameType::UninterpretedTextString
                        && rn
                            .value()
                            .map_or_else(|| stored.is_some(), |value| stored == Some(value))
                })
        };

        if let Some(granted) = options
            .hsm_granted_uids
            .as_ref()
            .filter(|_| !options.hsm_admin_prefixes.contains(&self.prefix))
        {
            for uid in &**granted {
                // Keys of another HSM instance do not parse with this prefix.
                let Ok((slot_id, object_id)) = parse_uid_with_prefix(uid, &self.prefix) else {
                    continue;
                };
                // Without metadata the key type cannot be checked against the filter (and the
                // key may no longer exist): skip it.
                let Some(meta) = self
                    .hsm
                    .get_key_metadata(slot_id, object_id.as_bytes())
                    .await
                    .unwrap_or_default()
                else {
                    continue;
                };
                if !filter_accepts(object_filter, &meta.key_type) || !wanted(uid, Some(&meta)) {
                    continue;
                }
                let key_state = state_of(Some(&meta));
                let attrs = build_find_attributes(&Some(meta), object_filter);
                uids.push((uid.clone(), key_state, attrs));
                if uids.len() >= limit {
                    break;
                }
            }
            return Ok(uids);
        }

        for slot_id in self.hsm.get_available_slot_list().await? {
            let found = self
                .hsm
                .find(slot_id, object_filter)
                .await
                .unwrap_or(vec![]);
            for object_id in found {
                trace!("Getting metadata for: {:02X?}", object_id);
                let object_meta = self
                    .hsm
                    .get_key_metadata(slot_id, &object_id)
                    .await
                    .unwrap_or_default();
                let object_string = match str::from_utf8(&object_id) {
                    Ok(object_string) => object_string,
                    Err(err) => {
                        error!("Failed to decode object_id {}", err);
                        continue;
                    }
                };
                let uid = format!("{}::{slot_id}::{object_string}", self.prefix);
                if !wanted(&uid, object_meta.as_ref()) {
                    continue;
                }
                trace!("Found: {uid}");
                // Populate basic attributes from HSM metadata so callers
                // (Locate, /access/owned) can display key info without a
                // separate GetAttributes round-trip.
                let attrs = build_find_attributes(&object_meta, object_filter);
                uids.push((uid, state_of(object_meta.as_ref()), attrs));
                if uids.len() >= limit {
                    return Ok(uids);
                }
            }
        }
        Ok(uids)
    }

    /// The key id of `uid`, which must be on this store's prefix and on `slot_id`.
    fn same_slot_key(&self, uid: &str, slot_id: usize, other_uid: &str) -> InterfaceResult<String> {
        let (uid_slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        if uid_slot_id != slot_id {
            return Err(InterfaceError::InvalidRequest(format!(
                "{uid} and {other_uid} must be on the same HSM slot"
            )));
        }
        Ok(key_id)
    }

    /// `hsm-bound` key distribution needs key templates: refuse on an HSM without them.
    fn ensure_distribution_support(&self) -> InterfaceResult<()> {
        if self.hsm.supports_key_templates() {
            Ok(())
        } else {
            Err(InterfaceError::NotSupported(format!(
                "HSM {} does not support CKA_DERIVE_TEMPLATE/CKA_UNWRAP_TEMPLATE, required for \
                 hsm-bound key distribution",
                self.prefix
            )))
        }
    }
}

#[async_trait(?Send)]
impl ObjectsStore for HsmStore {
    // Only single keys are created using this call,
    // keypair creation goes through the atomic operations
    /// Create a key on the HSM.
    async fn create(
        &self,
        uid: Option<String>,
        owner: &UserId,
        object: &Object,
        attributes: &Attributes,
        tags: &HashSet<String>,
        _domain: &str,
    ) -> InterfaceResult<String> {
        if !self.is_admin(owner) {
            return Err(InterfaceError::Unauthorized(
                "Only the HSM Admin can create HSM objects".to_owned(),
            ));
        }
        // try converting the rest of the uid into a slot_id
        let uid = uid.as_ref().ok_or_else(|| {
            InterfaceError::InvalidRequest(
                format!("An HSM create request must have a uid in the form of 'hsm::<slot_id>::<key_id>'. Got {uid:?}"
            ))
        })?;
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        if object.object_type() != ObjectType::SymmetricKey {
            return Err(InterfaceError::InvalidRequest(
                "Only symmetric keys can be created on the HSM in this server".to_owned(),
            ));
        }
        let algorithm = attributes.cryptographic_algorithm.as_ref().ok_or_else(|| {
            InterfaceError::InvalidRequest(
                "Create: HSM keys must have a cryptographic algorithm specified".to_owned(),
            )
        })?;
        if *algorithm != CryptographicAlgorithm::AES {
            return Err(InterfaceError::InvalidRequest(
                "Only AES symmetric keys can be created on the HSM in this server".to_owned(),
            ));
        }
        let key_length = attributes.cryptographic_length.as_ref().ok_or_else(|| {
            InterfaceError::InvalidRequest(
                "Symmetric key must have a cryptographic length specified".to_owned(),
            )
        })?;
        let key_length_in_bits = usize::try_from(*key_length)
            .map_err(|e| InterfaceError::InvalidRequest(format!("Invalid key length: {e}")))?;
        // A mask with `DeriveKey` makes a master key for in-HSM derivation; any other mask keeps
        // the default template (every usage allowed).
        if let Some(mask) = attributes
            .cryptographic_usage_mask
            .filter(|mask| mask.contains(CryptographicUsageMask::DeriveKey))
        {
            if mask != CryptographicUsageMask::DeriveKey {
                return Err(InterfaceError::InvalidRequest(
                    "An HSM master key must have DeriveKey as its only Cryptographic Usage Mask \
                     bit"
                    .to_owned(),
                ));
            }
            if attributes.sensitive == Some(false) {
                return Err(InterfaceError::InvalidRequest(
                    "An HSM master key must be sensitive".to_owned(),
                ));
            }
            if !self.hsm.supports_key_templates() {
                return Err(InterfaceError::NotSupported(format!(
                    "HSM {} does not support CKA_DERIVE_TEMPLATE/CKA_UNWRAP_TEMPLATE, required for \
                     hsm-bound key distribution",
                    self.prefix
                )));
            }
            self.hsm
                .create_key_with_usage(
                    slot_id,
                    key_id.as_bytes(),
                    HsmKeyAlgorithm::AES,
                    key_length_in_bits,
                    KeyUsageFlags::DERIVE,
                    tags,
                )
                .await?;
        } else {
            self.hsm
                .create_key(
                    slot_id,
                    key_id.as_bytes(),
                    HsmKeyAlgorithm::AES,
                    key_length_in_bits,
                    attributes.sensitive.unwrap_or(false),
                    tags,
                )
                .await?;
        }
        self.write_requested_validity(slot_id, &[&key_id], attributes)
            .await?;
        self.ensure_configured_kek_provenance(uid, slot_id, key_id.as_bytes())
            .await?;
        debug!("Created HSM AES Key of length {key_length} with id {uid}",);
        Ok(uid.to_owned())
    }

    async fn retrieve(&self, uid: &str) -> InterfaceResult<Option<ObjectWithMetadata>> {
        // try converting the rest of the UID into a slot_id and key id
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        match self.hsm.export(slot_id, key_id.as_bytes()).await {
            Ok(Some(hsm_object)) => {
                let mut owm =
                    to_object_with_metadata(&hsm_object, uid, self.owner_name(), &self.vendor_id)?;
                // Enrich attributes with keyset metadata from CKA_LABEL and CKA dates.
                if let Ok(Some(meta)) = self.hsm.get_key_metadata(slot_id, key_id.as_bytes()).await
                {
                    // Usage mask from the PKCS#11 attributes; the hardcoded mask from
                    // `to_object_with_metadata` is the fallback when the HSM does not expose them.
                    let usage_mask = meta.usage.map(|u| usage_mask_from_flags(&meta.key_type, u));
                    if let Some(mask) = usage_mask {
                        owm.attributes_mut().cryptographic_usage_mask = Some(mask);
                        if let Ok(key_attrs) = owm.object_mut().attributes_mut() {
                            key_attrs.cryptographic_usage_mask = Some(mask);
                        }
                    }
                    let attrs = owm.attributes_mut();
                    attrs.rotate_name = meta.rotate_name.as_deref().map(RotateName::text);
                    attrs.rotate_generation = meta.rotate_generation;
                    // HsmStore::update_object is a no-op for KMIP attributes so there is no
                    // persistent KMIP storage for the rotation schedule or the validity dates
                    // of HSM keys; they are recovered from the label and CKA_START/END_DATE
                    // so that downstream operations (auto-rotation re-key, lifecycle checks)
                    // see them.
                    apply_schedule_and_validity(attrs, &meta);
                    set_hsm_label(attrs, &self.vendor_id, &meta);
                    let (start, end) = meta.validity();
                    let state = state_from_validity(start, end, today_utc());
                    owm = owm.with_state(state);
                }
                Ok(Some(owm))
            }
            Ok(None) => Ok(None),
            Err(e) => {
                // The key cannot be exported — this may be because it is
                // non-extractable (sensitive flag in PKCS#11) or because
                // the PKCS#11 find-by-id/label re-lookup failed after initial
                // discovery. In either case, fall back to a metadata-only stub
                // so that attribute-only KMIP operations (GetAttributes, Locate
                // enrichment) succeed without accessing the key material.
                // Fixes: https://github.com/Cosmian/kms/issues/933
                debug!(
                    "HSM key {uid} export failed ({e}); falling back to metadata-only stub for \
                     attribute operations"
                );
                let meta = self
                    .hsm
                    .get_key_metadata(slot_id, key_id.as_bytes())
                    .await?;
                let Some(meta) = meta else {
                    return Ok(None);
                };
                if meta.sensitive {
                    let (state, attrs) = self.metadata_state(&meta);
                    Ok(Some(ObjectWithMetadata::new(
                        uid.to_owned(),
                        build_sensitive_stub_object(&meta),
                        self.owner_name().to_owned(),
                        state,
                        attrs,
                        String::new(),
                    )))
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Read from the PKCS#11 attributes only: the default implementation calls
    /// [`Self::retrieve`], which exports the key material.
    async fn retrieve_state(&self, uid: &str) -> InterfaceResult<Option<(State, Attributes)>> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        Ok(self
            .hsm
            .get_key_metadata(slot_id, key_id.as_bytes())
            .await?
            .map(|meta| self.metadata_state(&meta)))
    }

    async fn retrieve_tags(&self, uid: &str) -> InterfaceResult<HashSet<String>> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        Ok(self
            .hsm
            .get_key_metadata(slot_id, key_id.as_bytes())
            .await?
            .map_or_else(HashSet::new, |metadata| metadata.tags))
    }

    async fn update_object(
        &self,
        uid: &str,
        _object: &Object,
        _attributes: &Attributes,
        _tags: Option<&HashSet<String>>,
    ) -> InterfaceResult<()> {
        // HSM PKCS#11 slots have no generic KMIP attribute storage: attributes
        // such as Name cannot be persisted to the HSM. We return Ok so that
        // KMIP attribute-only operations (ModifyAttribute, SetAttribute) succeed
        // without error.  Operations that require key material (encrypt, decrypt,
        // wrap, unwrap) always go through the HSM crypto oracle and are unaffected.
        // See: https://github.com/Cosmian/kms/issues/933
        warn!(
            "ModifyAttribute/SetAttribute on HSM key {uid}: attribute update accepted but not \
             persisted to PKCS#11 slot (HSM does not support KMIP attribute storage)"
        );
        Ok(())
    }

    async fn update_state(&self, uid: &str, state: State) -> InterfaceResult<()> {
        // The state of an HSM key is computed from its validity dates. The only transition the
        // KMS can drive is Activate on a Pre-Active key: it moves the Activation Date to today.
        if state == State::Active {
            let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
            if let Some(meta) = self
                .hsm
                .get_key_metadata(slot_id, key_id.as_bytes())
                .await?
            {
                let (start, end) = meta.validity();
                let today = today_utc();
                match state_from_validity(start, end, today) {
                    State::Active => return Ok(()),
                    State::PreActive if self.hsm.supports_key_dates() => {
                        return self
                            .hsm
                            .set_key_validity_dates(slot_id, key_id.as_bytes(), Some(today), None)
                            .await;
                    }
                    _ => {}
                }
            }
        }
        Err(InterfaceError::InvalidRequest(
            "Update state is not supported for HSMs".to_owned(),
        ))
    }

    async fn delete(&self, uid: &str) -> InterfaceResult<()> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        self.hsm.delete(slot_id, key_id.as_bytes()).await?;
        Ok(())
    }

    async fn atomic(
        &self,
        user: &UserId,
        operations: &[AtomicOperation],
    ) -> InterfaceResult<Vec<String>> {
        if let Some((uid, _object, attributes, mut tags, algorithm)) =
            is_asymmetric_keypair_creation(operations, &self.vendor_id)?
        {
            debug!("Creating {algorithm:?} keypair with uid: {uid}");
            if !self.is_admin(user) {
                return Err(InterfaceError::Unauthorized(
                    "Only the HSM Admin can create HSM keypairs".to_owned(),
                ));
            }
            let (slot_id, sk_id) = parse_uid_with_prefix(&uid, &self.prefix)?;
            let pk_id = sk_id.clone() + SYSTEM_TAG_PUBLIC_KEY;
            let default_key_length = match algorithm {
                HsmKeypairAlgorithm::RSA => 2048,
                HsmKeypairAlgorithm::EC | HsmKeypairAlgorithm::Ecdh => 256,
                HsmKeypairAlgorithm::Ed25519 => 256,
                HsmKeypairAlgorithm::Ed448 => 456,
                #[cfg(feature = "non-fips")]
                HsmKeypairAlgorithm::Secp256k1 | HsmKeypairAlgorithm::X25519 => 256,
                #[cfg(feature = "non-fips")]
                HsmKeypairAlgorithm::Secp192k1 => 192,
                #[cfg(feature = "non-fips")]
                HsmKeypairAlgorithm::Hss(parameters) => parameters.cryptographic_length(),
            };
            // PKCS#11 generates both key objects from one shared tag set. Include both
            // system tags so private and public provider discovery can find the pair.
            tags.insert(SYSTEM_TAG_PRIVATE_KEY.to_owned());
            tags.insert(SYSTEM_TAG_PUBLIC_KEY.to_owned());
            self.hsm
                .create_keypair(
                    slot_id,
                    HsmKeyPairIds {
                        private: sk_id.as_bytes(),
                        public: pk_id.as_bytes(),
                    },
                    algorithm,
                    usize::try_from(
                        attributes
                            .cryptographic_length
                            .unwrap_or(default_key_length),
                    )
                    .map_err(|e| {
                        InterfaceError::InvalidRequest(format!("Invalid key length: {e}"))
                    })?,
                    algorithm.is_always_sensitive() || attributes.sensitive.unwrap_or(false),
                    &tags,
                )
                .await?;
            self.write_requested_validity(slot_id, &[&sk_id, &pk_id], &attributes)
                .await?;
            self.ensure_configured_kek_provenance(&uid, slot_id, sk_id.as_bytes())
                .await?;
            return Ok(vec![
                format!("{}::{slot_id}::{sk_id}", self.prefix),
                format!("{}::{slot_id}::{pk_id}", self.prefix),
            ]);
        }

        // Handle attribute-only updates (e.g., Fresh flag persisted after export/get) and the
        // `Activate` pair (object + state). The HSM does not store KMIP metadata attributes, so
        // update_object() accepts gracefully without error; update_state() writes the
        // Activation Date of a Pre-Active key.
        if operations.iter().all(|op| {
            matches!(
                op,
                AtomicOperation::UpdateObject(_) | AtomicOperation::UpdateState(_)
            )
        }) {
            for op in operations {
                match op {
                    AtomicOperation::UpdateObject((uid, object, attrs, tags)) => {
                        self.update_object(uid, object, attrs, tags.as_ref())
                            .await?;
                    }
                    AtomicOperation::UpdateState((uid, state)) => {
                        self.update_state(uid, *state).await?;
                    }
                    _ => {}
                }
            }
            return Ok(vec![]);
        }

        // A private key creation `hsm_keypair_algorithm` did not recognize: say which algorithm.
        if let Some((uid, attributes)) = operations.iter().find_map(|op| match op {
            AtomicOperation::Create((uid, _owner, object, attributes, _tags, _domain))
                if object.object_type() == ObjectType::PrivateKey =>
            {
                Some((uid, attributes))
            }
            _ => None,
        }) {
            return Err(InterfaceError::InvalidRequest(format!(
                "HSM key pair creation does not support the cryptographic algorithm {:?} (key \
                 {uid}); an HSM can only create {SUPPORTED_HSM_KEYPAIRS}",
                attributes.cryptographic_algorithm
            )));
        }

        Err(InterfaceError::InvalidRequest(
            "unsupported HSM atomic operation".to_owned(),
        ))
    }

    async fn is_object_owned_by(&self, _uid: &str, owner: &UserId) -> InterfaceResult<bool> {
        let is_admin = self.is_admin(owner);
        debug!("Is {owner} an HSM admin? {}", is_admin);
        Ok(is_admin)
    }

    async fn list_uids_for_tags(&self, tags: &HashSet<String>) -> InterfaceResult<HashSet<String>> {
        let mut uids = HashSet::new();
        for slot_id in self.hsm.get_available_slot_list().await? {
            for object_id in self.hsm.find(slot_id, HsmObjectFilter::Any).await? {
                let Some(metadata) = self.hsm.get_key_metadata(slot_id, &object_id).await? else {
                    continue;
                };
                if !tags.is_subset(&metadata.tags) {
                    continue;
                }
                let object_id = str::from_utf8(&object_id).map_err(|error| {
                    InterfaceError::InvalidRequest(format!(
                        "Failed decoding HSM object ID as UTF-8: {error}"
                    ))
                })?;
                uids.insert(format!("{}::{slot_id}::{object_id}", self.prefix));
            }
        }
        Ok(uids)
    }

    async fn find(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        user_must_be_owner: bool,
        vendor_id: &str,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        self.find_with_options(
            researched_attributes,
            state,
            user,
            user_must_be_owner,
            vendor_id,
            &FindOptions::default(),
        )
        .await
    }

    async fn find_with_options(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        user: &UserId,
        user_must_be_owner: bool,
        vendor_id: &str,
        options: &FindOptions,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        // When the caller requires ownership (e.g. /access/owned), non-admin
        // users should not see HSM keys — only HSM admins "own" HSM keys.
        if user_must_be_owner && !self.is_admin(user) {
            debug!(
                "User '{}' is not an HSM admin; skipping HSM keys for ownership query",
                user
            );
            return Ok(Vec::new());
        }
        self.find_matching(researched_attributes, state, vendor_id, options)
            .await
    }

    async fn find_due_for_rotation(
        &self,
        now: time::OffsetDateTime,
    ) -> InterfaceResult<Vec<(String, String)>> {
        let today = now.date();
        let slot_ids = self.hsm.get_available_slot_list().await?;
        let mut keys: Vec<(String, KeyMetadata)> = Vec::new();
        let mut max_generation: HashMap<String, i32> = HashMap::new();

        for slot_id in slot_ids {
            let found = self
                .hsm
                .find(slot_id, HsmObjectFilter::Any)
                .await
                .unwrap_or_default();
            for object_id in found {
                let Some(meta) = self
                    .hsm
                    .get_key_metadata(slot_id, &object_id)
                    .await
                    .unwrap_or_default()
                else {
                    continue;
                };
                let Ok(object_string) = std::str::from_utf8(&object_id) else {
                    continue;
                };
                if let Some(name) = &meta.rotate_name {
                    let generation = meta.rotate_generation.unwrap_or(0);
                    let max = max_generation.entry(name.clone()).or_insert(generation);
                    *max = (*max).max(generation);
                }
                keys.push((format!("{}::{slot_id}::{object_string}", self.prefix), meta));
            }
        }

        // The scheduler acts as the HSM admin that owns every HSM object (see retrieve()).
        Ok(keys
            .into_iter()
            .filter(|(_, meta)| {
                // A head whose Start Date (the Activation Date) is still ahead is Pre-Active.
                if meta.start_date.is_some_and(|start| start > today) {
                    return false;
                }
                // Keyset membership and a label schedule are both required: foreign PKCS#11
                // validity dates alone never opt a key into KMS automatic rotation.
                let Some(name) = meta.rotate_name.as_ref() else {
                    return false;
                };
                let Some(RotationSchedule {
                    interval_days,
                    anchor: Some(anchor),
                    ..
                }) = meta
                    .effective_rotation_schedule()
                    .filter(|schedule| schedule.interval_days > 0)
                else {
                    return false;
                };
                // Retired generations keep their anchor: only the keyset head may be rotated, so a repeated or partially failed tick never rotates twice.
                let is_head = max_generation
                    .get(name)
                    .is_some_and(|max| meta.rotate_generation.unwrap_or(0) >= *max);
                let due = anchor
                    .checked_add(time::Duration::days(i64::from(interval_days)))
                    .is_some_and(|due| today >= due);
                due && is_head
            })
            .map(|(uid, _)| (uid, self.owner_name().to_owned()))
            .collect())
    }

    /// Find HSM keys by keyset name, with optional generation and latest filters.
    ///
    /// The keyset name is parsed from `CKA_LABEL` which carries the format
    /// `rotate_name::generation::key_id[@latest]`. This allows keys to be
    /// addressed by their logical name rather than their physical UID.
    async fn find_by_rotate_name(
        &self,
        name: &str,
        generation: Option<i32>,
        // PKCS#11 objects have no KMIP "owner": every keyset member is returned whatever
        // the caller. The KMS enforces ownership/grants on the member it selects
        // (`load_keyset_member` / TryEach in the server's `crypto_op.rs`).
        _owner: &UserId,
    ) -> InterfaceResult<Vec<(String, Attributes)>> {
        // If `name` matches `{prefix}::{slot_id}::{key_id}`, only scan that specific slot.
        let slot_ids = if let Ok((target_slot, _)) = parse_uid_with_prefix(name, &self.prefix) {
            vec![target_slot]
        } else {
            self.hsm.get_available_slot_list().await?
        };
        let mut results = Vec::new();

        for slot_id in slot_ids {
            let found = self.hsm.find(slot_id, HsmObjectFilter::Any).await?;
            for object_id in found {
                let Some(meta) = self.hsm.get_key_metadata(slot_id, &object_id).await? else {
                    continue;
                };
                // Only consider keys that belong to this keyset
                let Some(ref key_rotate_name) = meta.rotate_name else {
                    continue;
                };
                if key_rotate_name != name {
                    continue;
                }
                // Optional generation filter
                if let Some(gen_filter) = generation
                    && meta.rotate_generation != Some(gen_filter)
                {
                    continue;
                }
                // Optional latest filter — removed: caller selects max generation instead
                let Ok(object_string) = std::str::from_utf8(&object_id) else {
                    continue;
                };
                let uid = format!("{}::{slot_id}::{object_string}", self.prefix);
                let attrs = build_keyset_attributes(&meta);
                results.push((uid, attrs));
            }
        }

        Ok(results)
    }

    async fn set_key_label(&self, uid: &str, label: &str) -> InterfaceResult<()> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        self.hsm
            .set_key_label(slot_id, key_id.as_bytes(), label)
            .await
    }

    async fn set_key_rotation_schedule(
        &self,
        uid: &str,
        interval_days: u32,
    ) -> InterfaceResult<()> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        let legacy_end_date = self
            .hsm
            .get_key_metadata(slot_id, key_id.as_bytes())
            .await?
            .and_then(|meta| meta.effective_rotation_schedule())
            .is_some_and(|schedule| schedule.legacy_end_date);
        self.hsm
            .set_key_rotation_schedule(
                slot_id,
                key_id.as_bytes(),
                RotationSchedule {
                    interval_days,
                    anchor: (interval_days > 0).then(today_utc),
                    legacy_end_date,
                },
            )
            .await
    }

    async fn set_key_validity_dates(
        &self,
        uid: &str,
        activation: Option<time::OffsetDateTime>,
        deactivation: Option<time::OffsetDateTime>,
    ) -> InterfaceResult<()> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        let now = time::OffsetDateTime::now_utc();
        self.hsm
            .set_key_validity_dates(
                slot_id,
                key_id.as_bytes(),
                activation.map(|t| activation_day(t, now)),
                deactivation.map(deactivation_day),
            )
            .await
    }

    fn supports_key_validity_dates(&self) -> bool {
        self.hsm.supports_key_dates()
    }

    /// Count all non-destroyed objects on this HSM.
    ///
    /// On an HSM every object present in a slot is by definition non-destroyed:
    /// deleted keys are physically removed from the device rather than being
    /// transitioned to a `Destroyed` state.  All HSM objects are also key
    /// material, so this delegates directly to [`Self::count_non_destroyed_keys`].
    async fn count_all_non_destroyed(&self) -> InterfaceResult<u64> {
        self.count_non_destroyed_keys().await
    }

    /// Count non-destroyed key objects across all HSM slots.
    ///
    /// All objects present in an HSM are cryptographic key material and are by
    /// definition non-destroyed (deleted keys are removed from the HSM).
    /// Each PKCS#11 slot is queried via `find(slot, HsmObjectFilter::Any)` and
    /// the returned key IDs are counted.  Slot errors are non-fatal: a failed
    /// slot contributes 0 and a warning is logged, so a single unavailable slot
    /// does not block the aggregate count.
    async fn count_non_destroyed_keys(&self) -> InterfaceResult<u64> {
        let slot_ids = self
            .hsm
            .get_available_slot_list()
            .await
            .unwrap_or_else(|e| {
                warn!("HSM count_non_destroyed_keys: failed to list slots: {e}");
                vec![]
            });
        let mut total: u64 = 0;
        for slot_id in slot_ids {
            match self.hsm.find(slot_id, HsmObjectFilter::Any).await {
                Ok(keys) => {
                    total = total.saturating_add(u64::try_from(keys.len()).unwrap_or(u64::MAX));
                }
                Err(e) => {
                    debug!("HSM count_non_destroyed_keys: slot {slot_id} query failed: {e}");
                }
            }
        }
        Ok(total)
    }

    /// Break the HSM keys down by type and algorithm.
    ///
    /// Each slot is queried once per typed filter; keys matched by no typed
    /// filter (e.g. generic secrets) are reported under an `Unknown` object
    /// type. PKCS#11 `find` does not return key lengths or KMIP states, so
    /// those dimensions stay `None`. A slot whose listing or any typed query
    /// fails is skipped entirely, so its keys are never misreported as `Unknown`;
    /// errors are non-fatal, as in [`Self::count_non_destroyed_keys`].
    async fn key_inventory(&self) -> InterfaceResult<Vec<(KeyInventoryBucket, u64)>> {
        const TYPED_FILTERS: [(HsmObjectFilter, &str, &str); 5] = [
            (HsmObjectFilter::AesKey, "SymmetricKey", "AES"),
            (HsmObjectFilter::RsaPrivateKey, "PrivateKey", "RSA"),
            (HsmObjectFilter::RsaPublicKey, "PublicKey", "RSA"),
            (HsmObjectFilter::EcPrivateKey, "PrivateKey", "EC"),
            (HsmObjectFilter::EcPublicKey, "PublicKey", "EC"),
        ];
        let slot_ids = self
            .hsm
            .get_available_slot_list()
            .await
            .unwrap_or_else(|e| {
                warn!("HSM key_inventory: failed to list slots: {e}");
                vec![]
            });
        let mut typed_counts = [0_u64; TYPED_FILTERS.len()];
        let mut unknown: u64 = 0;
        for slot_id in slot_ids {
            let total = match self.hsm.find(slot_id, HsmObjectFilter::Any).await {
                Ok(keys) => u64::try_from(keys.len()).unwrap_or(u64::MAX),
                Err(e) => {
                    debug!("HSM key_inventory: slot {slot_id} query failed: {e}");
                    continue;
                }
            };
            // A failed typed query would push that type's keys into `Unknown`: skip the slot.
            let mut slot_counts = [0_u64; TYPED_FILTERS.len()];
            let mut slot_failed = false;
            for ((filter, _, _), count) in TYPED_FILTERS.iter().zip(slot_counts.iter_mut()) {
                match self.hsm.find(slot_id, *filter).await {
                    Ok(keys) => *count = u64::try_from(keys.len()).unwrap_or(u64::MAX),
                    Err(e) => {
                        warn!(
                            "HSM key_inventory: slot {slot_id} typed query failed, slot skipped: {e}"
                        );
                        slot_failed = true;
                        break;
                    }
                }
            }
            if slot_failed {
                continue;
            }
            let typed_total = slot_counts.iter().fold(0_u64, |a, n| a.saturating_add(*n));
            for (acc, n) in typed_counts.iter_mut().zip(slot_counts) {
                *acc = acc.saturating_add(n);
            }
            unknown = unknown.saturating_add(total.saturating_sub(typed_total));
        }
        let mut inventory: Vec<(KeyInventoryBucket, u64)> = TYPED_FILTERS
            .iter()
            .zip(typed_counts)
            .filter(|(_, count)| *count > 0)
            .map(|((_, object_type, algorithm), count)| {
                (
                    KeyInventoryBucket {
                        object_type: (*object_type).to_owned(),
                        algorithm: Some((*algorithm).to_owned()),
                        key_length: None,
                        state: None,
                    },
                    count,
                )
            })
            .collect();
        if unknown > 0 {
            inventory.push((
                KeyInventoryBucket {
                    object_type: "Unknown".to_owned(),
                    algorithm: None,
                    key_length: None,
                    state: None,
                },
                unknown,
            ));
        }
        Ok(inventory)
    }

    /// Not reported for HSM keys: the `kms.keys.expiring_soon.count` metric covers database keys
    /// only, even though a PKCS#11 key may carry a `CKA_END_DATE`.
    async fn key_deactivation_dates(&self) -> InterfaceResult<Vec<time::OffsetDateTime>> {
        Ok(vec![])
    }

    /// HSM keys are physically stored on the device and never wrapped in KMIP format.
    async fn find_wrapped_by(
        &self,
        _wrapping_key_uid: &str,
        _user: &UserId,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        Ok(vec![])
    }

    async fn find_all(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        vendor_id: &str,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        // HSM objects have no concept of user ownership: every matching key is returned.
        self.find_matching(
            researched_attributes,
            state,
            vendor_id,
            &FindOptions::default(),
        )
        .await
    }

    async fn find_all_with_options(
        &self,
        researched_attributes: Option<&Attributes>,
        state: Option<State>,
        vendor_id: &str,
        options: &FindOptions,
    ) -> InterfaceResult<Vec<(String, State, Attributes)>> {
        self.find_matching(researched_attributes, state, vendor_id, options)
            .await
    }
}

/// AES-KW/KWP are only attempted on slots that advertise them.
fn ensure_key_wrap_supported(
    algorithm: &CryptoAlgorithm,
    supported_algorithms: &[CryptoAlgorithm],
    slot_id: usize,
) -> InterfaceResult<()> {
    if matches!(
        algorithm,
        CryptoAlgorithm::AesKeyWrap | CryptoAlgorithm::AesKeyWrapPad
    ) && !supported_algorithms.contains(algorithm)
    {
        return Err(InterfaceError::InvalidRequest(format!(
            "{algorithm:?} is not supported by HSM slot {slot_id}"
        )));
    }
    Ok(())
}

#[async_trait]
impl CryptoOracle for HsmStore {
    async fn encrypt(
        &self,
        uid: &str,
        data: &[u8],
        cryptographic_algorithm: Option<CryptoAlgorithm>,
        authenticated_encryption_additional_data: Option<&[u8]>,
        iv_counter_nonce: Option<&[u8]>,
    ) -> InterfaceResult<EncryptedContent> {
        if authenticated_encryption_additional_data.is_some() {
            return Err(InterfaceError::InvalidRequest(
                "Additional authenticated data are not supported on HSMs for now".to_owned(),
            ));
        }
        let (mut slot_id, mut key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        let supported_algorithms = self.hsm.get_supported_algorithms(slot_id).await?;
        // Key type is needed to pick a default algorithm, and to encrypt with the public half
        // of an RSA private key UID whatever the (explicit or default) algorithm.
        let key_type = if cryptographic_algorithm
            .as_ref()
            .is_none_or(CryptoAlgorithm::is_rsa)
        {
            self.hsm.get_key_type(slot_id, key_id.as_bytes()).await?
        } else {
            None
        };
        if matches!(key_type, Some(KeyType::RsaPrivateKey)) {
            // try fetching the corresponding public key
            let pk_uid = format!("{uid}_pk");
            debug!(
                "encrypt: an RSA private key {uid} was specified. Trying to use public key \
                 {pk_uid} for encryption"
            );
            (slot_id, key_id) = parse_uid_with_prefix(&pk_uid, &self.prefix)?;
            self.hsm
                .get_key_type(slot_id, key_id.as_bytes())
                .await?
                .ok_or_else(|| {
                    InterfaceError::InvalidRequest(format!(
                        "The key {uid} is a private key, but no public key {pk_uid} is available"
                    ))
                })?;
        }
        let cryptographic_algorithm = if let Some(ca) = cryptographic_algorithm {
            ca
        } else {
            debug!("Using default algorithm to encrypt");
            match key_type {
                None => {
                    return Err(InterfaceError::InvalidRequest(format!(
                        "The key type of key: {uid}, cannot be determined"
                    )));
                }
                Some(KeyType::AesKey) => CryptoAlgorithm::get_aes_algorithm(&supported_algorithms)?,
                Some(KeyType::RsaPublicKey | KeyType::RsaPrivateKey) => {
                    CryptoAlgorithm::get_rsa_algorithm(&supported_algorithms)?
                }
                Some(KeyType::EcPrivateKey | KeyType::EcPublicKey) => {
                    return Err(InterfaceError::InvalidRequest(
                        "EC keys cannot be used to encrypt: EC keys only support Sign/Verify"
                            .to_owned(),
                    ));
                }
                #[cfg(feature = "non-fips")]
                Some(KeyType::HssPrivateKey | KeyType::HssPublicKey) => {
                    return Err(InterfaceError::InvalidRequest(
                        "HSS/LMS keys cannot be used to encrypt: they only support Sign/Verify"
                            .to_owned(),
                    ));
                }
            }
        };
        ensure_key_wrap_supported(&cryptographic_algorithm, &supported_algorithms, slot_id)?;
        // Whether a caller-supplied AES-GCM IV is acceptable depends on the HSM build and
        // backend profile, so that decision is made by the HSM integration, not here.
        let mut content = self
            .hsm
            .encrypt(
                slot_id,
                key_id.as_bytes(),
                cryptographic_algorithm.clone(),
                data,
                iv_counter_nonce.unwrap_or_default(),
            )
            .await?;
        content.cryptographic_algorithm = Some(cryptographic_algorithm);
        Ok(content)
    }

    async fn decrypt(
        &self,
        uid: &str,
        data: &[u8],
        cryptographic_algorithm: Option<CryptoAlgorithm>,
        authenticated_encryption_additional_data: Option<&[u8]>,
    ) -> InterfaceResult<Zeroizing<Vec<u8>>> {
        if authenticated_encryption_additional_data.is_some() {
            return Err(InterfaceError::InvalidRequest(
                "Additional authenticated data are not supported on HSMs for now".to_owned(),
            ));
        }
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        let supported_algorithms = self.hsm.get_supported_algorithms(slot_id).await?;
        let cryptographic_algorithm = if let Some(ca) = cryptographic_algorithm {
            ca
        } else {
            debug!("Using default algorithm to decrypt");
            match self.hsm.get_key_type(slot_id, key_id.as_bytes()).await? {
                None => {
                    return Err(InterfaceError::InvalidRequest(
                        "The key {}type is not known".to_owned(),
                    ));
                }
                Some(key_type) => match key_type {
                    KeyType::AesKey => CryptoAlgorithm::get_aes_algorithm(&supported_algorithms)?,
                    KeyType::RsaPrivateKey => {
                        CryptoAlgorithm::get_rsa_algorithm(&supported_algorithms)?
                    }
                    KeyType::RsaPublicKey => {
                        return Err(InterfaceError::Default(
                            "An RSA public key cannot be used to decrypt".to_owned(),
                        ));
                    }
                    KeyType::EcPrivateKey | KeyType::EcPublicKey => {
                        return Err(InterfaceError::InvalidRequest(
                            "EC keys cannot be used to decrypt: EC keys only support Sign/Verify"
                                .to_owned(),
                        ));
                    }
                    #[cfg(feature = "non-fips")]
                    KeyType::HssPrivateKey | KeyType::HssPublicKey => {
                        return Err(InterfaceError::InvalidRequest(
                            "HSS/LMS keys cannot be used to decrypt: they only support \
                             Sign/Verify"
                                .to_owned(),
                        ));
                    }
                },
            }
        };
        ensure_key_wrap_supported(&cryptographic_algorithm, &supported_algorithms, slot_id)?;
        self.hsm
            .decrypt(slot_id, key_id.as_bytes(), cryptographic_algorithm, data)
            .await
    }

    async fn get_key_type(&self, uid: &str) -> InterfaceResult<Option<KeyType>> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        self.hsm.get_key_type(slot_id, key_id.as_bytes()).await
    }

    async fn set_key_wrap(&self, uid: &str, enabled: bool) -> InterfaceResult<()> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        if enabled {
            // Never widen a key's attributes on a slot that cannot use them.
            let supported = self.hsm.get_supported_algorithms(slot_id).await?;
            if !supported.contains(&CryptoAlgorithm::AesKeyWrap)
                && !supported.contains(&CryptoAlgorithm::AesKeyWrapPad)
            {
                return Err(InterfaceError::InvalidRequest(format!(
                    "AES key wrap is not supported by HSM slot {slot_id}"
                )));
            }
        }
        self.hsm
            .set_key_wrap(slot_id, key_id.as_bytes(), enabled)
            .await
    }

    async fn wrap_key(
        &self,
        uid: &str,
        wrapping_key_id: &str,
        algorithm: KeyWrapAlgorithm,
    ) -> InterfaceResult<Vec<u8>> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        let wrapping_key_id = if wrapping_key_id.starts_with(&format!("{}::", self.prefix)) {
            let (wrapping_slot_id, wrapping_id) =
                parse_uid_with_prefix(wrapping_key_id, &self.prefix)?;
            if wrapping_slot_id != slot_id {
                return Err(InterfaceError::InvalidRequest(format!(
                    "the wrapping key {wrapping_key_id} and the key {uid} must be on the same \
                     HSM slot"
                )));
            }
            wrapping_id
        } else {
            // a KMS UID held by the HSM as a trusted copy
            wrapping_key_id.to_owned()
        };
        self.hsm
            .wrap_key(
                slot_id,
                wrapping_key_id.as_bytes(),
                key_id.as_bytes(),
                algorithm,
            )
            .await
    }

    fn supports_key_templates(&self) -> bool {
        self.hsm.supports_key_templates()
    }

    async fn is_distribution_kek(&self, uid: &str) -> InterfaceResult<bool> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        if self
            .hsm
            .has_unwrap_template(slot_id, key_id.as_bytes())
            .await?
        {
            return Ok(true);
        }
        // A token that cannot store templates (Kryoptic) never reports one: fall back to the
        // KEK profile, so a conforming key there is still never opened by the KMS. An HSM
        // failure stays an error (the caller refuses).
        match self
            .hsm
            .check_distribution_kek(slot_id, key_id.as_bytes(), uid)
            .await
        {
            Ok(()) => Ok(true),
            // an HSM without key distribution cannot hold a distribution KEK
            Err(InterfaceError::InvalidRequest(_) | InterfaceError::NotSupported(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn derive_and_wrap(
        &self,
        base_uid: &str,
        wrapping_uid: &str,
        derivation: Sp800108Derivation<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        if !matches!(derivation.length_in_bits, 128 | 256) {
            return Err(InterfaceError::InvalidRequest(format!(
                "NIST800-108-C derives 128 or 256 bit keys, not {}",
                derivation.length_in_bits
            )));
        }
        let (slot_id, base_key_id) = parse_uid_with_prefix(base_uid, &self.prefix)?;
        let wrapping_key_id = self.same_slot_key(wrapping_uid, slot_id, base_uid)?;
        self.ensure_distribution_support()?;
        if !self.hsm.supports_sp800_108_counter_kdf(slot_id).await? {
            return Err(InterfaceError::NotSupported(format!(
                "HSM {} does not support CKM_SP800_108_COUNTER_KDF (NIST SP 800-108 counter mode)",
                self.prefix
            )));
        }
        self.hsm
            .check_distribution_kek(slot_id, wrapping_key_id.as_bytes(), wrapping_uid)
            .await?;
        self.hsm
            .derive_and_wrap(
                slot_id,
                base_key_id.as_bytes(),
                wrapping_key_id.as_bytes(),
                derivation,
            )
            .await
    }

    async fn unwrap_key(
        &self,
        uid: &str,
        unwrapping_uid: &str,
        wrapped: &[u8],
        usage: KeyUsageFlags,
        tags: &HashSet<String>,
    ) -> InterfaceResult<()> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        let unwrapping_key_id = self.same_slot_key(unwrapping_uid, slot_id, uid)?;
        self.ensure_distribution_support()?;
        self.hsm
            .check_distribution_kek(slot_id, unwrapping_key_id.as_bytes(), unwrapping_uid)
            .await?;
        self.hsm
            .unwrap_key(
                slot_id,
                unwrapping_key_id.as_bytes(),
                key_id.as_bytes(),
                wrapped,
                usage,
                tags,
            )
            .await
    }

    async fn rewrap_under_ecdh(
        &self,
        ec_uid: &str,
        request: EcdhRewrap<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        let (slot_id, ec_key_id) = parse_uid_with_prefix(ec_uid, &self.prefix)?;
        self.hsm
            .rewrap_under_ecdh(slot_id, ec_key_id.as_bytes(), request)
            .await
    }

    async fn rewrap_rsa_oaep_under_ecdh(
        &self,
        rsa_uid: &str,
        ec_uid: &str,
        request: RsaOaepRewrap<'_>,
    ) -> InterfaceResult<Vec<u8>> {
        let (slot_id, rsa_key_id) = parse_uid_with_prefix(rsa_uid, &self.prefix)?;
        let (ec_slot_id, ec_key_id) = parse_uid_with_prefix(ec_uid, &self.prefix)?;
        if ec_slot_id != slot_id {
            return Err(InterfaceError::InvalidRequest(format!(
                "the ECDH key {ec_uid} must be on the slot of the RSA key {rsa_uid}"
            )));
        }
        self.hsm
            .rewrap_rsa_oaep_under_ecdh(
                slot_id,
                rsa_key_id.as_bytes(),
                ec_key_id.as_bytes(),
                request,
            )
            .await
    }

    async fn get_key_metadata(&self, uid: &str) -> InterfaceResult<Option<KeyMetadata>> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        self.hsm.get_key_metadata(slot_id, key_id.as_bytes()).await
    }

    async fn get_key_provenance(&self, uid: &str) -> InterfaceResult<Option<KeyProvenance>> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        self.hsm
            .get_key_provenance(slot_id, key_id.as_bytes())
            .await
    }

    async fn sign(
        &self,
        uid: &str,
        data: &[u8],
        cryptographic_parameters: Option<
            &cosmian_kmip::kmip_2_1::kmip_types::CryptographicParameters,
        >,
        input_is_digest: bool,
    ) -> InterfaceResult<Vec<u8>> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        let uid = uid.to_owned();
        let cryptographic_parameters = cryptographic_parameters.cloned();
        let data_len = data.len();
        let resolve_algorithm: Box<
            dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
                + Send
                + Sync
                + 'static,
        > = Box::new(move |metadata: &SigningKeyMetadata| {
            let key_type = match metadata.key_type.clone() {
                KeyType::RsaPrivateKey => KeyType::RsaPrivateKey,
                KeyType::EcPrivateKey => KeyType::EcPrivateKey,
                #[cfg(feature = "non-fips")]
                KeyType::HssPrivateKey => KeyType::HssPrivateKey,
                other => {
                    return Err(InterfaceError::InvalidRequest(format!(
                        "Sign: key {uid} is a {other:?}, expected an RSA, EC or HSS private key"
                    )));
                }
            };
            let algorithm = SigningAlgorithm::from_kmip(
                cryptographic_parameters.as_ref(),
                key_type,
                metadata.curve,
                input_is_digest,
                data_len,
            )?;
            debug!("sign: using algorithm {algorithm:?} for key {uid}");
            Ok(algorithm)
        });
        self.hsm
            .sign_with_metadata(slot_id, key_id.as_bytes(), resolve_algorithm, data)
            .await
    }

    async fn signature_verify(
        &self,
        uid: &str,
        data: &[u8],
        signature: &[u8],
        cryptographic_parameters: Option<
            &cosmian_kmip::kmip_2_1::kmip_types::CryptographicParameters,
        >,
        input_is_digest: bool,
    ) -> InterfaceResult<bool> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        let uid = uid.to_owned();
        let cryptographic_parameters = cryptographic_parameters.cloned();
        let data_len = data.len();
        let resolve_algorithm: Box<
            dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
                + Send
                + Sync
                + 'static,
        > = Box::new(move |metadata: &SigningKeyMetadata| {
            let key_type = match metadata.key_type.clone() {
                key_type @ (KeyType::RsaPublicKey
                | KeyType::RsaPrivateKey
                | KeyType::EcPublicKey
                | KeyType::EcPrivateKey) => key_type,
                #[cfg(feature = "non-fips")]
                key_type @ (KeyType::HssPublicKey | KeyType::HssPrivateKey) => key_type,
                other => {
                    return Err(InterfaceError::InvalidRequest(format!(
                        "SignatureVerify: key {uid} is a {other:?}, expected an RSA, EC or HSS key"
                    )));
                }
            };
            let algorithm = SigningAlgorithm::from_kmip(
                cryptographic_parameters.as_ref(),
                key_type,
                metadata.curve,
                input_is_digest,
                data_len,
            )?;
            debug!("signature_verify: using algorithm {algorithm:?} for key {uid}");
            Ok(algorithm)
        });
        self.hsm
            .verify_with_metadata(
                slot_id,
                key_id.as_bytes(),
                resolve_algorithm,
                data,
                signature,
            )
            .await
    }

    async fn mac(
        &self,
        uid: &str,
        data: &[u8],
        cryptographic_parameters: Option<
            &cosmian_kmip::kmip_2_1::kmip_types::CryptographicParameters,
        >,
    ) -> InterfaceResult<Vec<u8>> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        let uid = uid.to_owned();
        let cryptographic_parameters = cryptographic_parameters.cloned();
        let resolve_algorithm: Box<
            dyn for<'a> Fn(&'a MacKeyMetadata) -> InterfaceResult<MacAlgorithm>
                + Send
                + Sync
                + 'static,
        > = Box::new(move |metadata: &MacKeyMetadata| {
            if metadata.key_type != KeyType::AesKey {
                return Err(InterfaceError::InvalidRequest(format!(
                    "MAC: key {uid} is a {:?}, expected a symmetric key",
                    metadata.key_type
                )));
            }
            let algorithm = MacAlgorithm::from_kmip(cryptographic_parameters.as_ref())?;
            debug!("mac: using algorithm {algorithm:?} for key {uid}");
            Ok(algorithm)
        });
        self.hsm
            .mac_with_metadata(slot_id, key_id.as_bytes(), resolve_algorithm, data)
            .await
    }

    async fn mac_verify(
        &self,
        uid: &str,
        data: &[u8],
        mac_data: &[u8],
        cryptographic_parameters: Option<
            &cosmian_kmip::kmip_2_1::kmip_types::CryptographicParameters,
        >,
    ) -> InterfaceResult<bool> {
        let (slot_id, key_id) = parse_uid_with_prefix(uid, &self.prefix)?;
        let uid = uid.to_owned();
        let cryptographic_parameters = cryptographic_parameters.cloned();
        let resolve_algorithm: Box<
            dyn for<'a> Fn(&'a MacKeyMetadata) -> InterfaceResult<MacAlgorithm>
                + Send
                + Sync
                + 'static,
        > = Box::new(move |metadata: &MacKeyMetadata| {
            if metadata.key_type != KeyType::AesKey {
                return Err(InterfaceError::InvalidRequest(format!(
                    "MACVerify: key {uid} is a {:?}, expected a symmetric key",
                    metadata.key_type
                )));
            }
            let algorithm = MacAlgorithm::from_kmip(cryptographic_parameters.as_ref())?;
            debug!("mac_verify: using algorithm {algorithm:?} for key {uid}");
            Ok(algorithm)
        });
        self.hsm
            .verify_mac_with_metadata(
                slot_id,
                key_id.as_bytes(),
                resolve_algorithm,
                data,
                mac_data,
            )
            .await
    }
}

/// Largest `activation_date` lead over the server clock still treated as "now" on HSM key
/// creation. The PKCS#11 provider and CNG send `activation_date = now` on every key creation;
/// the window absorbs client clock skew (CNG does not back-date its timestamp).
pub const HSM_ACTIVATION_CLOCK_SKEW: time::Duration = time::Duration::minutes(5);

fn today_utc() -> time::Date {
    time::OffsetDateTime::now_utc().date()
}

/// `CK_DATE` for a KMIP Activation Date: never activate early.
///
/// A date up to [`HSM_ACTIVATION_CLOCK_SKEW`] in the future is "now". Beyond that, a date that
/// is not at midnight rounds up to the next UTC day.
fn activation_day(t: time::OffsetDateTime, now: time::OffsetDateTime) -> time::Date {
    let t = t.to_offset(time::UtcOffset::UTC);
    let now = now.to_offset(time::UtcOffset::UTC);
    if t <= now + HSM_ACTIVATION_CLOCK_SKEW {
        return t.min(now).date();
    }
    if t.time() == time::Time::MIDNIGHT {
        t.date()
    } else {
        t.date().next_day().unwrap_or_else(|| t.date())
    }
}

/// `CK_DATE` for a KMIP Deactivation Date: never deactivate late, so the UTC day is truncated.
const fn deactivation_day(t: time::OffsetDateTime) -> time::Date {
    t.to_offset(time::UtcOffset::UTC).date()
}

/// Lifecycle state of an HSM key from its validity dates.
fn state_from_validity(
    start: Option<time::Date>,
    end: Option<time::Date>,
    today: time::Date,
) -> State {
    if end.is_some_and(|end| end <= today) {
        State::Deactivated
    } else if start.is_some_and(|start| start > today) {
        State::PreActive
    } else {
        State::Active
    }
}

/// Expose the raw `CKA_LABEL` as the read-only vendor attribute `hsm-label`; no-op for an
/// unlabelled key.
fn set_hsm_label(attrs: &mut Attributes, vendor_id: &str, meta: &KeyMetadata) {
    if !meta.label.is_empty() {
        attrs.set_vendor_attribute(
            vendor_id,
            VENDOR_ATTR_HSM_LABEL,
            VendorAttributeValue::TextString(meta.label.clone()),
        );
    }
}

/// Fill the rotation schedule and the validity dates of `attrs` from the key metadata.
fn apply_schedule_and_validity(attrs: &mut Attributes, meta: &KeyMetadata) {
    if let Some(RotationSchedule {
        interval_days,
        anchor: Some(anchor),
        ..
    }) = meta
        .effective_rotation_schedule()
        .filter(|schedule| schedule.interval_days > 0)
    {
        attrs.rotate_date = Some(anchor.midnight().assume_utc());
        attrs.rotate_interval = Some(i64::from(interval_days) * crate::SECS_PER_DAY);
    }
    let (start, end) = meta.validity();
    attrs.activation_date = start.map(|d| d.midnight().assume_utc());
    attrs.deactivation_date = end.map(|d| d.midnight().assume_utc());
}

/// Map PKCS#11 usage attributes to a KMIP usage mask for an AES or RSA key.
///
/// `CKA_SIGN`/`CKA_VERIFY` on a secret key mean MAC generation/verification.
/// EC keys are not handled: their flags are never read.
fn usage_mask_from_flags(key_type: &KeyType, flags: KeyUsageFlags) -> CryptographicUsageMask {
    let is_aes = *key_type == KeyType::AesKey;
    let mut mask = CryptographicUsageMask::empty();
    for (attribute, bit) in [
        (KeyUsageFlags::ENCRYPT, CryptographicUsageMask::Encrypt),
        (KeyUsageFlags::DECRYPT, CryptographicUsageMask::Decrypt),
        (KeyUsageFlags::WRAP, CryptographicUsageMask::WrapKey),
        (KeyUsageFlags::UNWRAP, CryptographicUsageMask::UnwrapKey),
        (KeyUsageFlags::DERIVE, CryptographicUsageMask::DeriveKey),
        (
            KeyUsageFlags::SIGN,
            if is_aes {
                CryptographicUsageMask::MACGenerate
            } else {
                CryptographicUsageMask::Sign
            },
        ),
        (
            KeyUsageFlags::VERIFY,
            if is_aes {
                CryptographicUsageMask::MACVerify
            } else {
                CryptographicUsageMask::Verify
            },
        ),
    ] {
        if flags.contains(attribute) {
            mask |= bit;
        }
    }
    mask
}

/// Build a metadata-only `Attributes` struct for a non-extractable (sensitive) HSM key.
///
/// Used when `hsm.export()` fails with a sensitive-key error, and by `retrieve_state`. The
/// stub allows attribute-only KMIP operations (`ModifyAttribute`, `GetAttributes`) to succeed
/// without accessing the key material.
/// See: <https://github.com/Cosmian/kms/issues/933>
fn build_sensitive_stub_attributes(meta: &KeyMetadata) -> Attributes {
    let (algorithm, obj_type, usage_mask, key_format_type) = match meta.key_type {
        KeyType::AesKey => (
            CryptographicAlgorithm::AES,
            ObjectType::SymmetricKey,
            CryptographicUsageMask::Encrypt
                | CryptographicUsageMask::Decrypt
                | CryptographicUsageMask::WrapKey
                | CryptographicUsageMask::UnwrapKey
                | CryptographicUsageMask::KeyAgreement,
            KeyFormatType::Raw,
        ),
        KeyType::RsaPrivateKey => (
            CryptographicAlgorithm::RSA,
            ObjectType::PrivateKey,
            CryptographicUsageMask::Decrypt
                | CryptographicUsageMask::UnwrapKey
                | CryptographicUsageMask::Sign,
            KeyFormatType::PKCS1,
        ),
        KeyType::RsaPublicKey => (
            CryptographicAlgorithm::RSA,
            ObjectType::PublicKey,
            CryptographicUsageMask::Encrypt
                | CryptographicUsageMask::WrapKey
                | CryptographicUsageMask::Verify,
            KeyFormatType::PKCS1,
        ),
        KeyType::EcPrivateKey => (
            ec_algorithm(meta.curve),
            ObjectType::PrivateKey,
            ec_curve_to_usage_mask(meta.curve, ObjectType::PrivateKey),
            ec_key_format_type(ObjectType::PrivateKey),
        ),
        KeyType::EcPublicKey => (
            ec_algorithm(meta.curve),
            ObjectType::PublicKey,
            ec_curve_to_usage_mask(meta.curve, ObjectType::PublicKey),
            ec_key_format_type(ObjectType::PublicKey),
        ),
        #[cfg(feature = "non-fips")]
        KeyType::HssPrivateKey => (
            CryptographicAlgorithm::HSS_LMS,
            ObjectType::PrivateKey,
            CryptographicUsageMask::Sign,
            KeyFormatType::Raw,
        ),
        #[cfg(feature = "non-fips")]
        KeyType::HssPublicKey => (
            CryptographicAlgorithm::HSS_LMS,
            ObjectType::PublicKey,
            CryptographicUsageMask::Verify,
            KeyFormatType::Raw,
        ),
    };
    let usage_mask = meta
        .usage
        .map_or(usage_mask, |u| usage_mask_from_flags(&meta.key_type, u));
    let mut attributes = Attributes {
        cryptographic_algorithm: Some(algorithm),
        cryptographic_length: Some(i32::try_from(meta.key_length_in_bits).unwrap_or_default()),
        object_type: Some(obj_type),
        cryptographic_usage_mask: Some(usage_mask),
        key_format_type: Some(key_format_type),
        cryptographic_domain_parameters: meta.curve.map(ec_domain_parameters_for_curve),
        sensitive: Some(meta.sensitive),
        rotate_name: meta.rotate_name.as_deref().map(RotateName::text),
        rotate_generation: meta.rotate_generation,
        usage_limits: meta.hss.as_ref().and_then(hss_usage_limits),
        ..Attributes::default()
    };
    apply_schedule_and_validity(&mut attributes, meta);
    attributes
}

/// The remaining signatures of an HSS/LMS private key as KMIP Usage Limits (unit `Object`):
/// the Count is `CKA_HSS_KEYS_REMAINING`, read from the HSM on every retrieve.
fn hss_usage_limits(state: &HssKeyState) -> Option<UsageLimits> {
    Some(UsageLimits {
        usage_limits_unit: UsageLimitsUnit::Object,
        usage_limits_count: Some(i64::try_from(state.keys_remaining?).unwrap_or(i64::MAX)),
        usage_limits_total: i64::try_from(state.parameters.total_signatures()).unwrap_or(i64::MAX),
    })
}

/// A Raw HSS/LMS key object: the RFC 8554 §6.1 public key, or no bytes for the private key
/// that never leaves the HSM.
#[cfg(feature = "non-fips")]
fn hss_raw_key_object(object_type: ObjectType, bytes: &[u8], attributes: Attributes) -> Object {
    let key_block = KeyBlock {
        key_format_type: KeyFormatType::Raw,
        key_compression_type: None,
        cryptographic_algorithm: Some(CryptographicAlgorithm::HSS_LMS),
        cryptographic_length: attributes.cryptographic_length,
        key_value: Some(KeyValue::Structure {
            key_material: KmipKeyMaterial::ByteString(Zeroizing::new(bytes.to_vec()).into()),
            attributes: Some(Box::new(attributes)),
        }),
        key_wrapping_data: None,
    };
    if object_type == ObjectType::PrivateKey {
        Object::PrivateKey(PrivateKey { key_block })
    } else {
        Object::PublicKey(PublicKey { key_block })
    }
}

/// Build a stub KMIP `Object` for a non-extractable (sensitive) HSM key.
///
/// The `key_value` is intentionally empty because the key bytes cannot be
/// exported from the HSM. This stub is only used for attribute-only operations.
/// See: <https://github.com/Cosmian/kms/issues/933>
fn build_sensitive_stub_object(meta: &KeyMetadata) -> Object {
    let length = i32::try_from(meta.key_length_in_bits).unwrap_or_default();
    match meta.key_type {
        KeyType::AesKey => {
            let attributes = Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(length),
                object_type: Some(ObjectType::SymmetricKey),
                sensitive: Some(meta.sensitive),
                ..Attributes::default()
            };
            Object::SymmetricKey(SymmetricKey {
                key_block: KeyBlock {
                    key_format_type: KeyFormatType::TransparentSymmetricKey,
                    key_compression_type: None,
                    key_value: Some(KeyValue::Structure {
                        key_material: KmipKeyMaterial::TransparentSymmetricKey {
                            key: cosmian_kmip::SensitiveBytes::default(),
                        },
                        attributes: Some(Box::new(attributes)),
                    }),
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    cryptographic_length: Some(length),
                    key_wrapping_data: None,
                },
            })
        }
        KeyType::RsaPrivateKey | KeyType::RsaPublicKey => {
            let obj_type = if meta.key_type == KeyType::RsaPrivateKey {
                ObjectType::PrivateKey
            } else {
                ObjectType::PublicKey
            };
            let attributes = Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                cryptographic_length: Some(length),
                object_type: Some(obj_type),
                sensitive: Some(meta.sensitive),
                ..Attributes::default()
            };
            let modulus = Box::new(BigInt::from_bytes_be(Sign::Plus, &[]));
            let (key_format_type, key_material) = if obj_type == ObjectType::PrivateKey {
                (
                    KeyFormatType::TransparentRSAPrivateKey,
                    KmipKeyMaterial::TransparentRSAPrivateKey {
                        modulus,
                        private_exponent: None,
                        public_exponent: None,
                        p: None,
                        q: None,
                        prime_exponent_p: None,
                        prime_exponent_q: None,
                        c_r_t_coefficient: None,
                    },
                )
            } else {
                (
                    KeyFormatType::TransparentRSAPublicKey,
                    TransparentRSAPublicKey {
                        modulus,
                        public_exponent: Box::new(BigInt::from_bytes_be(Sign::Plus, &[])),
                    },
                )
            };
            let key_block = KeyBlock {
                key_format_type,
                key_compression_type: None,
                key_value: Some(KeyValue::Structure {
                    key_material,
                    attributes: Some(Box::new(attributes)),
                }),
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                cryptographic_length: Some(length),
                key_wrapping_data: None,
            };
            if obj_type == ObjectType::PrivateKey {
                Object::PrivateKey(PrivateKey { key_block })
            } else {
                Object::PublicKey(PublicKey { key_block })
            }
        }
        KeyType::EcPrivateKey | KeyType::EcPublicKey => {
            let obj_type = if meta.key_type == KeyType::EcPrivateKey {
                ObjectType::PrivateKey
            } else {
                ObjectType::PublicKey
            };
            let algorithm = ec_algorithm(meta.curve);
            let recommended_curve =
                ec_curve_to_recommended_curve(meta.curve.unwrap_or(EcCurve::P256));
            let attributes = Attributes {
                cryptographic_algorithm: Some(algorithm),
                cryptographic_length: Some(length),
                object_type: Some(obj_type),
                key_format_type: Some(ec_key_format_type(obj_type)),
                cryptographic_domain_parameters: meta.curve.map(ec_domain_parameters_for_curve),
                sensitive: Some(meta.sensitive),
                ..Attributes::default()
            };
            if obj_type == ObjectType::PrivateKey {
                Object::PrivateKey(PrivateKey {
                    key_block: KeyBlock {
                        key_format_type: KeyFormatType::TransparentECPrivateKey,
                        key_compression_type: None,
                        key_value: Some(KeyValue::Structure {
                            key_material: KmipKeyMaterial::TransparentECPrivateKey {
                                recommended_curve,
                                d: Box::new(SafeBigInt::from_bytes_be(&[])),
                            },
                            attributes: Some(Box::new(attributes)),
                        }),
                        cryptographic_algorithm: Some(algorithm),
                        cryptographic_length: Some(length),
                        key_wrapping_data: None,
                    },
                })
            } else {
                Object::PublicKey(PublicKey {
                    key_block: KeyBlock {
                        key_format_type: KeyFormatType::TransparentECPublicKey,
                        key_compression_type: None,
                        key_value: Some(KeyValue::Structure {
                            key_material: KmipKeyMaterial::TransparentECPublicKey {
                                recommended_curve,
                                q_string: vec![],
                            },
                            attributes: Some(Box::new(attributes)),
                        }),
                        cryptographic_algorithm: Some(algorithm),
                        cryptographic_length: Some(length),
                        key_wrapping_data: None,
                    },
                })
            }
        }
        #[cfg(feature = "non-fips")]
        KeyType::HssPrivateKey | KeyType::HssPublicKey => {
            let object_type = if meta.key_type == KeyType::HssPrivateKey {
                ObjectType::PrivateKey
            } else {
                ObjectType::PublicKey
            };
            hss_raw_key_object(
                object_type,
                &[],
                Attributes {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::HSS_LMS),
                    cryptographic_length: Some(length),
                    object_type: Some(object_type),
                    key_format_type: Some(KeyFormatType::Raw),
                    sensitive: Some(meta.sensitive),
                    usage_limits: meta.hss.as_ref().and_then(hss_usage_limits),
                    ..Attributes::default()
                },
            )
        }
    }
}

/// Build an `Attributes` struct populated with keyset metadata from `KeyMetadata`.
/// Used by `find_by_rotate_name` to return `rotate_name`/`generation`/`latest` to callers.
fn build_keyset_attributes(meta: &KeyMetadata) -> Attributes {
    let mut attrs = build_find_attributes(&Some(meta.clone()), HsmObjectFilter::Any);
    attrs.rotate_name = meta.rotate_name.as_deref().map(RotateName::text);
    attrs.rotate_generation = meta.rotate_generation;
    attrs
}

/// Whether a key of `key_type` is one `HSM::find(filter)` would list.
const fn filter_accepts(filter: HsmObjectFilter, key_type: &KeyType) -> bool {
    matches!(
        (filter, key_type),
        (HsmObjectFilter::Any, _)
            | (HsmObjectFilter::AesKey, KeyType::AesKey)
            | (
                HsmObjectFilter::RsaKey,
                KeyType::RsaPrivateKey | KeyType::RsaPublicKey
            )
            | (HsmObjectFilter::RsaPrivateKey, KeyType::RsaPrivateKey)
            | (HsmObjectFilter::RsaPublicKey, KeyType::RsaPublicKey)
            | (
                HsmObjectFilter::EcKey,
                KeyType::EcPrivateKey | KeyType::EcPublicKey
            )
            | (HsmObjectFilter::EcPrivateKey, KeyType::EcPrivateKey)
            | (HsmObjectFilter::EcPublicKey, KeyType::EcPublicKey)
    )
}

fn build_find_attributes(meta: &Option<KeyMetadata>, filter: HsmObjectFilter) -> Attributes {
    let mut attrs = Attributes::default();
    if let Some(m) = meta {
        attrs.cryptographic_length = Some(i32::try_from(m.key_length_in_bits).unwrap_or_default());
        apply_schedule_and_validity(&mut attrs, m);
        match m.key_type {
            KeyType::AesKey => {
                attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::AES);
                attrs.object_type = Some(ObjectType::SymmetricKey);
                attrs.key_format_type = Some(KeyFormatType::Raw);
            }
            KeyType::RsaPrivateKey => {
                attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::RSA);
                attrs.object_type = Some(ObjectType::PrivateKey);
                attrs.key_format_type = Some(KeyFormatType::PKCS1);
            }
            KeyType::RsaPublicKey => {
                attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::RSA);
                attrs.object_type = Some(ObjectType::PublicKey);
                attrs.key_format_type = Some(KeyFormatType::PKCS1);
            }
            KeyType::EcPrivateKey => {
                attrs.cryptographic_algorithm = Some(ec_algorithm(m.curve));
                attrs.object_type = Some(ObjectType::PrivateKey);
                attrs.key_format_type = Some(ec_key_format_type(ObjectType::PrivateKey));
                attrs.cryptographic_domain_parameters = m.curve.map(ec_domain_parameters_for_curve);
            }
            KeyType::EcPublicKey => {
                attrs.cryptographic_algorithm = Some(ec_algorithm(m.curve));
                attrs.object_type = Some(ObjectType::PublicKey);
                attrs.key_format_type = Some(ec_key_format_type(ObjectType::PublicKey));
                attrs.cryptographic_domain_parameters = m.curve.map(ec_domain_parameters_for_curve);
            }
            #[cfg(feature = "non-fips")]
            KeyType::HssPrivateKey | KeyType::HssPublicKey => {
                attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::HSS_LMS);
                attrs.object_type = Some(if m.key_type == KeyType::HssPrivateKey {
                    ObjectType::PrivateKey
                } else {
                    ObjectType::PublicKey
                });
                attrs.key_format_type = Some(KeyFormatType::Raw);
            }
        }
    } else {
        // No metadata available — infer from the filter
        match filter {
            HsmObjectFilter::AesKey => {
                attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::AES);
                attrs.object_type = Some(ObjectType::SymmetricKey);
                attrs.key_format_type = Some(KeyFormatType::Raw);
            }
            HsmObjectFilter::RsaKey => {
                attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::RSA);
            }
            HsmObjectFilter::RsaPrivateKey => {
                attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::RSA);
                attrs.object_type = Some(ObjectType::PrivateKey);
                attrs.key_format_type = Some(KeyFormatType::PKCS1);
            }
            HsmObjectFilter::RsaPublicKey => {
                attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::RSA);
                attrs.object_type = Some(ObjectType::PublicKey);
                attrs.key_format_type = Some(KeyFormatType::PKCS1);
            }
            HsmObjectFilter::EcKey => {
                attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::EC);
            }
            HsmObjectFilter::EcPrivateKey => {
                attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::EC);
                attrs.object_type = Some(ObjectType::PrivateKey);
                attrs.key_format_type = Some(KeyFormatType::TransparentECPrivateKey);
            }
            HsmObjectFilter::EcPublicKey => {
                attrs.cryptographic_algorithm = Some(CryptographicAlgorithm::EC);
                attrs.object_type = Some(ObjectType::PublicKey);
                attrs.key_format_type = Some(KeyFormatType::TransparentECPublicKey);
            }
            HsmObjectFilter::Any => {}
        }
    }
    attrs
}

/// The filter fields an HSM key answers from its metadata besides type, length, tags and rotate
/// name, the way `retrieve` reports them; `None` when the filter sets none of them.
fn metadata_filter(filter: &Attributes, vendor_id: &str) -> Option<Attributes> {
    // A Date at its largest value means "undefined", as in the attribute index.
    let defined = |date: Option<time::OffsetDateTime>| date.filter(|d| d.date() != time::Date::MAX);
    let mut wanted = Attributes {
        sensitive: filter.sensitive,
        cryptographic_usage_mask: filter.cryptographic_usage_mask,
        key_format_type: filter.key_format_type,
        activation_date: defined(filter.activation_date),
        deactivation_date: defined(filter.deactivation_date),
        rotate_date: defined(filter.rotate_date),
        rotate_interval: filter.rotate_interval,
        rotate_generation: filter.rotate_generation,
        cryptographic_domain_parameters: filter.cryptographic_domain_parameters,
        ..Attributes::default()
    };
    if let Some(label) = filter.get_vendor_attribute_value(vendor_id, VENDOR_ATTR_HSM_LABEL) {
        wanted.set_vendor_attribute(vendor_id, VENDOR_ATTR_HSM_LABEL, label.clone());
    }
    (wanted != Attributes::default()).then_some(wanted)
}

/// Whether the HSM key of `meta` holds every value of `wanted`, compared as the attribute index
/// compares them: a usage mask holds every requested bit, a Date is equal to the second.
fn metadata_matches(wanted: &Attributes, vendor_id: &str, meta: &KeyMetadata) -> bool {
    let mut held = build_sensitive_stub_attributes(meta);
    set_hsm_label(&mut held, vendor_id, meta);
    let same_second = |want: Option<time::OffsetDateTime>, have: Option<time::OffsetDateTime>| {
        want.is_none_or(|w| have.is_some_and(|h| h.unix_timestamp() == w.unix_timestamp()))
    };
    wanted.sensitive.is_none_or(|w| held.sensitive == Some(w))
        && wanted
            .cryptographic_usage_mask
            .is_none_or(|w| held.cryptographic_usage_mask.is_some_and(|m| m.contains(w)))
        && wanted
            .key_format_type
            .is_none_or(|w| held.key_format_type == Some(w))
        && same_second(wanted.activation_date, held.activation_date)
        && same_second(wanted.deactivation_date, held.deactivation_date)
        && same_second(wanted.rotate_date, held.rotate_date)
        && wanted
            .rotate_interval
            .is_none_or(|w| held.rotate_interval == Some(w))
        && wanted
            .rotate_generation
            .is_none_or(|w| held.rotate_generation == Some(w))
        && wanted
            .cryptographic_domain_parameters
            .is_none_or(|w| held.cryptographic_domain_parameters == Some(w))
        && wanted
            .get_vendor_attribute_value(vendor_id, VENDOR_ATTR_HSM_LABEL)
            .is_none_or(|w| {
                held.get_vendor_attribute_value(vendor_id, VENDOR_ATTR_HSM_LABEL) == Some(w)
            })
}

fn check_basic_compatibility(
    vendor_id: &str,
    researched_attributes: &Attributes,
    state: Option<State>,
) -> InterfaceResult<()> {
    // The state of an HSM key is computed from its validity dates.
    if let Some(s) = state
        && !matches!(s, State::PreActive | State::Active | State::Deactivated)
    {
        return Err(InterfaceError::Default(format!(
            "Unsupported state for HSMs: expected PreActive, Active or Deactivated, got {s:?}"
        )));
    }

    // Allow-list of what `find_matching` evaluates on the HSM key metadata (the fields below and
    // those of `metadata_filter`). An HSM key carries no other attribute, so a filter on one
    // matches no HSM key (KMIP 2.1 §6.1.28: every requested attribute must match) rather than
    // being ignored, which returned every key (#1680, #935).
    let mut unevaluated = Attributes {
        unique_identifier: None,
        state: None,
        object_type: None,
        cryptographic_algorithm: None,
        cryptographic_length: None,
        rotate_name: None,
        sensitive: None,
        cryptographic_usage_mask: None,
        key_format_type: None,
        activation_date: None,
        deactivation_date: None,
        rotate_date: None,
        rotate_interval: None,
        rotate_generation: None,
        cryptographic_domain_parameters: None,
        ..researched_attributes.clone()
    };
    // Tags and the HSM label are served from the HSM key metadata; any other Vendor Attribute is
    // not stored there.
    unevaluated.vendor_attributes = unevaluated
        .vendor_attributes
        .map(|vas| {
            vas.into_iter()
                .filter(|va| {
                    !(va.vendor_identification == vendor_id
                        && (va.attribute_name == VENDOR_ATTR_TAG
                            || va.attribute_name == VENDOR_ATTR_HSM_LABEL))
                })
                .collect::<Vec<_>>()
        })
        .filter(|vas| !vas.is_empty());
    // An empty Name list names nothing.
    if unevaluated.name.as_ref().is_some_and(Vec::is_empty) {
        unevaluated.name = None;
    }
    if unevaluated != Attributes::default() {
        return Err(InterfaceError::Default(format!(
            "Unsupported attributes for HSMs: {unevaluated}"
        )));
    }
    Ok(())
}

/// The creation of RSA/EC key pairs is done via 2 atomic operations,
/// one to create the private key and one to generate the public key.
/// All the information we need is contained in the atomic operation
/// to create the private key, so we recover it here
///
/// # Returns
/// - the UID of the private key
/// - the object of the private key
/// - the attributes of the private key
/// - the `HsmKeypairAlgorithm` to delegate key generation to (RSA or EC)
#[cfg(not(feature = "non-fips"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as the non-fips twin, which refuses HSS/LMS without parameters"
)]
const fn hsm_keypair_algorithm(
    attributes: &Attributes,
    _vendor_id: &str,
) -> InterfaceResult<Option<HsmKeypairAlgorithm>> {
    Ok(match attributes.cryptographic_algorithm {
        Some(CryptographicAlgorithm::RSA) => Some(HsmKeypairAlgorithm::RSA),
        Some(CryptographicAlgorithm::EC | CryptographicAlgorithm::ECDSA) => {
            Some(HsmKeypairAlgorithm::EC)
        }
        // key agreement only (`EcKeyUsage::KeyAgreement`): `CKA_DERIVE`, e.g. an `ecdh-aes-key-wrap` key encryption key
        Some(CryptographicAlgorithm::ECDH) => Some(HsmKeypairAlgorithm::Ecdh),
        Some(CryptographicAlgorithm::Ed25519) => Some(HsmKeypairAlgorithm::Ed25519),
        Some(CryptographicAlgorithm::Ed448) => Some(HsmKeypairAlgorithm::Ed448),
        _ => None,
    })
}

/// As the FIPS version, plus the non-FIPS curves and HSS/LMS, whose parameter set is read from
/// the `hss-parameters` vendor attribute of `vendor_id`.
#[cfg(feature = "non-fips")]
fn hsm_keypair_algorithm(
    attributes: &Attributes,
    vendor_id: &str,
) -> InterfaceResult<Option<HsmKeypairAlgorithm>> {
    use cosmian_kmip::kmip_2_1::extra::hss::{HssParameters, VENDOR_ATTR_HSS_PARAMETERS};
    Ok(match attributes.cryptographic_algorithm {
        Some(CryptographicAlgorithm::HSS_LMS) => {
            let parameters = HssParameters::from_attributes(attributes, vendor_id)
                .map_err(|e| InterfaceError::InvalidRequest(e.to_string()))?
                .ok_or_else(|| {
                    InterfaceError::InvalidRequest(format!(
                        "an HSS/LMS key pair needs the {VENDOR_ATTR_HSS_PARAMETERS} vendor \
                         attribute"
                    ))
                })?;
            Some(HsmKeypairAlgorithm::Hss(parameters))
        }
        Some(CryptographicAlgorithm::RSA) => Some(HsmKeypairAlgorithm::RSA),
        Some(CryptographicAlgorithm::ECDH)
            if matches!(
                attributes
                    .cryptographic_domain_parameters
                    .as_ref()
                    .and_then(|parameters| parameters.recommended_curve),
                Some(RecommendedCurve::CURVE25519)
            ) =>
        {
            Some(HsmKeypairAlgorithm::X25519)
        }
        Some(
            CryptographicAlgorithm::EC
            | CryptographicAlgorithm::ECDH
            | CryptographicAlgorithm::ECDSA,
        ) if matches!(
            attributes
                .cryptographic_domain_parameters
                .as_ref()
                .and_then(|parameters| parameters.recommended_curve),
            Some(RecommendedCurve::SECP256K1)
        ) =>
        {
            Some(HsmKeypairAlgorithm::Secp256k1)
        }
        Some(
            CryptographicAlgorithm::EC
            | CryptographicAlgorithm::ECDH
            | CryptographicAlgorithm::ECDSA,
        ) if matches!(
            attributes
                .cryptographic_domain_parameters
                .as_ref()
                .and_then(|parameters| parameters.recommended_curve),
            Some(RecommendedCurve::SECP192K1)
        ) =>
        {
            Some(HsmKeypairAlgorithm::Secp192k1)
        }
        Some(CryptographicAlgorithm::EC | CryptographicAlgorithm::ECDSA) => {
            Some(HsmKeypairAlgorithm::EC)
        }
        // key agreement only (`EcKeyUsage::KeyAgreement`): `CKA_DERIVE`, e.g. an `ecdh-aes-key-wrap` key encryption key
        Some(CryptographicAlgorithm::ECDH) => Some(HsmKeypairAlgorithm::Ecdh),
        Some(CryptographicAlgorithm::Ed25519) => Some(HsmKeypairAlgorithm::Ed25519),
        Some(CryptographicAlgorithm::Ed448) => Some(HsmKeypairAlgorithm::Ed448),
        _ => None,
    })
}

/// The private key creation of a key pair the HSM can generate, if `operations` hold one.
///
/// # Errors
/// An HSS/LMS key pair without a valid `hss-parameters` vendor attribute.
type KeypairCreation = (
    String,
    Object,
    Attributes,
    HashSet<String>,
    HsmKeypairAlgorithm,
);

fn is_asymmetric_keypair_creation(
    operations: &[AtomicOperation],
    vendor_id: &str,
) -> InterfaceResult<Option<KeypairCreation>> {
    for op in operations {
        if let AtomicOperation::Create((uid, _owner, object, attributes, tags, _domain)) = op
            && object.object_type() == ObjectType::PrivateKey
            && let Some(algorithm) = hsm_keypair_algorithm(attributes, vendor_id)?
        {
            return Ok(Some((
                uid.clone(),
                object.clone(),
                attributes.clone(),
                tags.clone(),
                algorithm,
            )));
        }
    }
    Ok(None)
}

/// Parse the `uid` into a `(slot_id, key_id)` pair, stripping the given prefix.
fn parse_uid_with_prefix(uid: &str, prefix: &str) -> Result<(usize, String), InterfaceError> {
    let rest = uid
        .strip_prefix(&format!("{prefix}::"))
        .ok_or_else(|| {
            InterfaceError::InvalidRequest(format!(
                "An HSM request must have a uid in the form of '{prefix}::<slot_id>::<key_id>', got: {uid}"
            ))
        })?;
    let (slot_id, key_id) = rest.split_once("::").ok_or_else(|| {
        InterfaceError::InvalidRequest(format!(
            "An HSM request must have a uid in the form of '{prefix}::<slot_id>::<key_id>', got: {uid}"
        ))
    })?;
    let slot_id = slot_id.parse::<usize>().map_err(|e| {
        InterfaceError::InvalidRequest(format!("The slot_id must be a valid unsigned integer: {e}"))
    })?;
    Ok((slot_id, key_id.to_owned()))
}

fn to_object_with_metadata(
    hsm_object: &HsmObject,
    uid: &str,
    user: &str,
    vendor_id: &str,
) -> InterfaceResult<ObjectWithMetadata> {
    match hsm_object.key_material() {
        KeyMaterial::AesKey(bytes) => {
            let length: i32 = 8 * i32::try_from(bytes.len())
                .map_err(|e| InterfaceError::InvalidRequest(format!("Invalid key length: {e}")))?;
            let mut attributes = Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(length),
                object_type: Some(ObjectType::SymmetricKey),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::Encrypt
                        | CryptographicUsageMask::Decrypt
                        | CryptographicUsageMask::WrapKey
                        | CryptographicUsageMask::UnwrapKey
                        | CryptographicUsageMask::KeyAgreement,
                ),
                ..Attributes::default()
            };
            let mut tags = hsm_object.tags().clone();
            tags.insert(SYSTEM_TAG_SYMMETRIC_KEY.to_owned());
            attributes
                .set_tags(vendor_id, tags)
                .map_err(|e| InterfaceError::InvalidRequest(format!("Invalid tags: {e}")))?;
            let kmip_key_material = KmipKeyMaterial::TransparentSymmetricKey {
                key: bytes.clone().into(),
            };
            let object = Object::SymmetricKey(SymmetricKey {
                key_block: KeyBlock {
                    key_format_type: KeyFormatType::TransparentSymmetricKey,
                    key_compression_type: None,
                    key_value: Some(KeyValue::Structure {
                        key_material: kmip_key_material,
                        attributes: Some(Box::new(attributes.clone())),
                    }),
                    cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                    cryptographic_length: Some(
                        8 * i32::try_from(bytes.len()).map_err(|e| {
                            InterfaceError::InvalidRequest(format!("Invalid key length: {e}"))
                        })?,
                    ),
                    key_wrapping_data: None,
                },
            });
            Ok(ObjectWithMetadata::new(
                uid.to_owned(),
                object,
                user.to_owned(),
                State::Active,
                attributes,
                String::new(),
            ))
        }
        KeyMaterial::RsaPrivateKey(km) => {
            let mut attributes = Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                cryptographic_length: Some(
                    8 * i32::try_from(km.modulus.len()).map_err(|e| {
                        InterfaceError::InvalidRequest(format!("Invalid key length: {e}"))
                    })?,
                ),
                object_type: Some(ObjectType::PrivateKey),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::Decrypt
                        | CryptographicUsageMask::UnwrapKey
                        | CryptographicUsageMask::Sign,
                ),
                ..Attributes::default()
            };
            let mut tags = hsm_object.tags().clone();
            tags.insert(SYSTEM_TAG_PRIVATE_KEY.to_owned());
            attributes
                .set_tags(vendor_id, tags)
                .map_err(|e| InterfaceError::InvalidRequest(format!("Invalid tags: {e}")))?;
            let kmip_key_material = KmipKeyMaterial::TransparentRSAPrivateKey {
                modulus: Box::new(BigInt::from_bytes_be(Sign::Plus, km.modulus.as_slice())),
                private_exponent: Some(Box::new(SafeBigInt::from_bytes_be(
                    km.private_exponent.as_slice(),
                ))),
                public_exponent: Some(Box::new(BigInt::from_bytes_be(
                    Sign::Plus,
                    km.public_exponent.as_slice(),
                ))),
                p: Some(Box::new(SafeBigInt::from_bytes_be(km.prime_1.as_slice()))),
                q: Some(Box::new(SafeBigInt::from_bytes_be(km.prime_2.as_slice()))),
                prime_exponent_p: Some(Box::new(SafeBigInt::from_bytes_be(
                    km.exponent_1.as_slice(),
                ))),
                prime_exponent_q: Some(Box::new(SafeBigInt::from_bytes_be(
                    km.exponent_2.as_slice(),
                ))),
                c_r_t_coefficient: Some(Box::new(SafeBigInt::from_bytes_be(
                    km.coefficient.as_slice(),
                ))),
            };
            let object = Object::PrivateKey(PrivateKey {
                key_block: KeyBlock {
                    key_format_type: KeyFormatType::TransparentRSAPrivateKey,
                    key_compression_type: None,
                    key_value: Some(KeyValue::Structure {
                        key_material: kmip_key_material,
                        attributes: Some(Box::new(attributes.clone())),
                    }),
                    cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                    cryptographic_length: Some(
                        8 * i32::try_from(km.modulus.len()).map_err(|e| {
                            InterfaceError::InvalidRequest(format!("Invalid key length: {e}"))
                        })?,
                    ),
                    key_wrapping_data: None,
                },
            });
            Ok(ObjectWithMetadata::new(
                uid.to_owned(),
                object,
                user.to_owned(),
                State::Active,
                attributes,
                String::new(),
            ))
        }
        KeyMaterial::RsaPublicKey(km) => {
            let mut attributes = Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                cryptographic_length: Some(
                    i32::try_from(km.modulus.len()).map_err(|e| {
                        InterfaceError::InvalidRequest(format!("Invalid key length: {e}"))
                    })? * 8,
                ),
                object_type: Some(ObjectType::PublicKey),
                cryptographic_usage_mask: Some(
                    CryptographicUsageMask::Encrypt
                        | CryptographicUsageMask::WrapKey
                        | CryptographicUsageMask::Verify,
                ),
                ..Attributes::default()
            };
            let mut tags = hsm_object.tags().clone();
            tags.insert(SYSTEM_TAG_PUBLIC_KEY.to_owned());
            attributes
                .set_tags(vendor_id, tags)
                .map_err(|e| InterfaceError::InvalidRequest(format!("Invalid tags: {e}")))?;
            let kmip_key_material = TransparentRSAPublicKey {
                modulus: Box::new(BigInt::from_bytes_be(Sign::Plus, km.modulus.as_slice())),
                public_exponent: Box::new(BigInt::from_bytes_be(
                    Sign::Plus,
                    km.public_exponent.as_slice(),
                )),
            };
            let object = Object::PublicKey(PublicKey {
                key_block: KeyBlock {
                    key_format_type: KeyFormatType::TransparentRSAPublicKey,
                    key_compression_type: None,
                    key_value: Some(KeyValue::Structure {
                        key_material: kmip_key_material,
                        attributes: Some(Box::new(attributes.clone())),
                    }),
                    cryptographic_algorithm: Some(CryptographicAlgorithm::RSA),
                    cryptographic_length: Some(
                        i32::try_from(km.modulus.len()).map_err(|e| {
                            InterfaceError::InvalidRequest(format!("Invalid key length: {e}"))
                        })? * 8,
                    ),
                    key_wrapping_data: None,
                },
            });
            Ok(ObjectWithMetadata::new(
                uid.to_owned(),
                object,
                user.to_owned(),
                State::Active,
                attributes,
                String::new(),
            ))
        }
        KeyMaterial::EcPrivateKey(km) => {
            let recommended_curve = ec_curve_to_recommended_curve(km.curve);
            let algorithm = ec_curve_to_algorithm(km.curve);
            let mut attributes = Attributes {
                cryptographic_algorithm: Some(algorithm),
                cryptographic_length: Some(i32::try_from(km.curve.key_length_in_bits()).map_err(
                    |e| InterfaceError::InvalidRequest(format!("Invalid key length: {e}")),
                )?),
                object_type: Some(ObjectType::PrivateKey),
                cryptographic_usage_mask: Some(ec_curve_to_usage_mask(
                    Some(km.curve),
                    ObjectType::PrivateKey,
                )),
                key_format_type: Some(KeyFormatType::TransparentECPrivateKey),
                cryptographic_domain_parameters: Some(ec_domain_parameters_for_curve(km.curve)),
                ..Attributes::default()
            };
            let mut tags = hsm_object.tags().clone();
            tags.insert(SYSTEM_TAG_PRIVATE_KEY.to_owned());
            attributes
                .set_tags(vendor_id, tags)
                .map_err(|e| InterfaceError::InvalidRequest(format!("Invalid tags: {e}")))?;
            let kmip_key_material = KmipKeyMaterial::TransparentECPrivateKey {
                recommended_curve,
                d: Box::new(SafeBigInt::from_bytes_be(km.d.as_slice())),
            };
            let object = Object::PrivateKey(PrivateKey {
                key_block: KeyBlock {
                    key_format_type: KeyFormatType::TransparentECPrivateKey,
                    key_compression_type: None,
                    key_value: Some(KeyValue::Structure {
                        key_material: kmip_key_material,
                        attributes: Some(Box::new(attributes.clone())),
                    }),
                    cryptographic_algorithm: Some(algorithm),
                    cryptographic_length: Some(
                        i32::try_from(km.curve.key_length_in_bits()).map_err(|e| {
                            InterfaceError::InvalidRequest(format!("Invalid key length: {e}"))
                        })?,
                    ),
                    key_wrapping_data: None,
                },
            });
            Ok(ObjectWithMetadata::new(
                uid.to_owned(),
                object,
                user.to_owned(),
                State::Active,
                attributes,
                String::new(),
            ))
        }
        KeyMaterial::EcPublicKey(km) => {
            let recommended_curve = ec_curve_to_recommended_curve(km.curve);
            let algorithm = ec_curve_to_algorithm(km.curve);
            let mut attributes = Attributes {
                cryptographic_algorithm: Some(algorithm),
                cryptographic_length: Some(i32::try_from(km.curve.key_length_in_bits()).map_err(
                    |e| InterfaceError::InvalidRequest(format!("Invalid key length: {e}")),
                )?),
                object_type: Some(ObjectType::PublicKey),
                cryptographic_usage_mask: Some(ec_curve_to_usage_mask(
                    Some(km.curve),
                    ObjectType::PublicKey,
                )),
                key_format_type: Some(KeyFormatType::TransparentECPublicKey),
                cryptographic_domain_parameters: Some(ec_domain_parameters_for_curve(km.curve)),
                ..Attributes::default()
            };
            let mut tags = hsm_object.tags().clone();
            tags.insert(SYSTEM_TAG_PUBLIC_KEY.to_owned());
            attributes
                .set_tags(vendor_id, tags)
                .map_err(|e| InterfaceError::InvalidRequest(format!("Invalid tags: {e}")))?;
            let kmip_key_material = KmipKeyMaterial::TransparentECPublicKey {
                recommended_curve,
                q_string: km.q.clone(),
            };
            let object = Object::PublicKey(PublicKey {
                key_block: KeyBlock {
                    key_format_type: KeyFormatType::TransparentECPublicKey,
                    key_compression_type: None,
                    key_value: Some(KeyValue::Structure {
                        key_material: kmip_key_material,
                        attributes: Some(Box::new(attributes.clone())),
                    }),
                    cryptographic_algorithm: Some(algorithm),
                    cryptographic_length: Some(
                        i32::try_from(km.curve.key_length_in_bits()).map_err(|e| {
                            InterfaceError::InvalidRequest(format!("Invalid key length: {e}"))
                        })?,
                    ),
                    key_wrapping_data: None,
                },
            });
            Ok(ObjectWithMetadata::new(
                uid.to_owned(),
                object,
                user.to_owned(),
                State::Active,
                attributes,
                String::new(),
            ))
        }
        #[cfg(feature = "non-fips")]
        KeyMaterial::HssPublicKey(bytes) => {
            // RFC 8554 §6.1: u32str(L) || LMS type || LM-OTS type || I (16) || T[1] (m bytes)
            let m = bytes.len().checked_sub(28).filter(|m| matches!(m, 24 | 32));
            let length = m.and_then(|m| i32::try_from(8 * m).ok()).ok_or_else(|| {
                InterfaceError::InvalidRequest(format!(
                    "HSS/LMS public key {uid}: invalid length {}",
                    bytes.len()
                ))
            })?;
            let mut attributes = Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::HSS_LMS),
                cryptographic_length: Some(length),
                object_type: Some(ObjectType::PublicKey),
                cryptographic_usage_mask: Some(CryptographicUsageMask::Verify),
                key_format_type: Some(KeyFormatType::Raw),
                ..Attributes::default()
            };
            let mut tags = hsm_object.tags().clone();
            tags.insert(SYSTEM_TAG_PUBLIC_KEY.to_owned());
            attributes
                .set_tags(vendor_id, tags)
                .map_err(|e| InterfaceError::InvalidRequest(format!("Invalid tags: {e}")))?;
            let object = hss_raw_key_object(ObjectType::PublicKey, bytes, attributes.clone());
            Ok(ObjectWithMetadata::new(
                uid.to_owned(),
                object,
                user.to_owned(),
                State::Active,
                attributes,
                String::new(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeSet, HashSet},
        sync::Arc,
    };

    use async_trait::async_trait;
    #[cfg(feature = "non-fips")]
    use cosmian_kmip::kmip_2_1::{
        kmip_data_structures::{KeyMaterial as KmipKeyMaterial, KeyValue},
        kmip_objects::Object,
    };
    use cosmian_kmip::{
        kmip_0::kmip_types::{CryptographicUsageMask, State},
        kmip_2_1::{
            extra::{VENDOR_ATTR_HSM_LABEL, tagging::SYSTEM_TAG_SYMMETRIC_KEY},
            kmip_attributes::Attributes,
            kmip_objects::ObjectType,
            kmip_types::{
                CryptographicAlgorithm, CryptographicParameters, DigitalSignatureAlgorithm,
                KeyFormatType, Name, NameType, RecommendedCurve, VendorAttributeValue,
            },
        },
    };
    use zeroize::Zeroizing;

    use super::{
        build_sensitive_stub_attributes, build_sensitive_stub_object, check_basic_compatibility,
        to_object_with_metadata, usage_mask_from_flags,
    };
    use crate::{
        CryptoAlgorithm, CryptoOracle, EcCurve, EcPrivateKeyMaterial, FindOptions, HSM,
        HashingAlgorithm, HsmKeyAlgorithm, HsmKeyPairIds, HsmKeypairAlgorithm, HsmObject,
        HsmObjectFilter, InterfaceError, InterfaceResult, KeyMaterial, KeyMetadata, KeyType,
        MacAlgorithm, MacKeyMetadata, ObjectsStore, SigningAlgorithm, SigningKeyMetadata, UserId,
        crypto_oracle::{EncryptedContent, KeyUsageFlags},
        hsm::HsmStore,
    };
    type SigningAlgorithmResolver = Box<
        dyn for<'a> Fn(&'a SigningKeyMetadata) -> InterfaceResult<SigningAlgorithm>
            + Send
            + Sync
            + 'static,
    >;
    type MacAlgorithmResolver = Box<
        dyn for<'a> Fn(&'a MacKeyMetadata) -> InterfaceResult<MacAlgorithm> + Send + Sync + 'static,
    >;

    // ── mockall-generated test double for HSM ─────────────────────────────────

    mockall::mock! {
        /// Auto-generated test double for the `HSM` trait.
        /// All async methods get expectation machinery; `hsm_lib` is a concrete
        /// no-op implementation that always returns `None` (avoids mockall's
        /// limitations with `&self`-bounded reference return types).
        pub Hsm {}

        #[async_trait]
        impl HSM for Hsm {
            async fn get_available_slot_list(&self) -> InterfaceResult<Vec<usize>>;
            async fn check_slot(&self, slot_id: usize) -> InterfaceResult<()>;
            async fn find(
                &self,
                slot_id: usize,
                object_filter: HsmObjectFilter,
            ) -> InterfaceResult<Vec<Vec<u8>>>;
            async fn get_supported_algorithms(
                &self,
                slot_id: usize,
            ) -> InterfaceResult<Vec<CryptoAlgorithm>>;
            async fn create_key<'a>(
                &'a self,
                slot_id: usize,
                id: &'a [u8],
                algorithm: HsmKeyAlgorithm,
                key_length_in_bits: usize,
                sensitive: bool,
                tags: &'a HashSet<String>,
            ) -> InterfaceResult<()>;
            async fn create_keypair<'a>(
                &'a self,
                slot_id: usize,
                ids: HsmKeyPairIds<'a>,
                algorithm: HsmKeypairAlgorithm,
                key_length_in_bits: usize,
                sensitive: bool,
                tags: &'a HashSet<String>,
            ) -> InterfaceResult<()>;
            async fn export(
                &self,
                slot_id: usize,
                object_id: &[u8],
            ) -> InterfaceResult<Option<HsmObject>>;
            async fn delete(&self, slot_id: usize, object_id: &[u8]) -> InterfaceResult<()>;
            async fn encrypt<'a>(
                &'a self,
                slot_id: usize,
                key_id: &'a [u8],
                algorithm: CryptoAlgorithm,
                data: &'a [u8],
                iv_counter_nonce: &'a [u8],
            ) -> InterfaceResult<EncryptedContent>;
            async fn decrypt(
                &self,
                slot_id: usize,
                key_id: &[u8],
                algorithm: CryptoAlgorithm,
                data: &[u8],
            ) -> InterfaceResult<Zeroizing<Vec<u8>>>;
            async fn get_key_type(
                &self,
                slot_id: usize,
                key_id: &[u8],
            ) -> InterfaceResult<Option<KeyType>>;
            async fn get_key_metadata(
                &self,
                slot_id: usize,
                key_id: &[u8],
            ) -> InterfaceResult<Option<KeyMetadata>>;
            async fn sign_with_metadata(
                &self,
                slot_id: usize,
                key_id: &[u8],
                resolve_algorithm: SigningAlgorithmResolver,
                data: &[u8],
            ) -> InterfaceResult<Vec<u8>>;
            async fn verify_with_metadata(
                &self,
                slot_id: usize,
                key_id: &[u8],
                resolve_algorithm: SigningAlgorithmResolver,
                data: &[u8],
                signature: &[u8],
            ) -> InterfaceResult<bool>;
            async fn mac_with_metadata(
                &self,
                slot_id: usize,
                key_id: &[u8],
                resolve_algorithm: MacAlgorithmResolver,
                data: &[u8],
            ) -> InterfaceResult<Vec<u8>>;
            async fn verify_mac_with_metadata(
                &self,
                slot_id: usize,
                key_id: &[u8],
                resolve_algorithm: MacAlgorithmResolver,
                data: &[u8],
                mac_data: &[u8],
            ) -> InterfaceResult<bool>;
            async fn generate_random(
                &self,
                slot_id: usize,
                len: usize,
            ) -> InterfaceResult<Vec<u8>>;
            async fn seed_random(&self, slot_id: usize, seed: &[u8]) -> InterfaceResult<()>;
            async fn set_key_validity_dates(
                &self,
                slot_id: usize,
                key_id: &[u8],
                start: Option<time::Date>,
                end: Option<time::Date>,
            ) -> InterfaceResult<()>;
            async fn set_key_rotation_schedule(
                &self,
                slot_id: usize,
                key_id: &[u8],
                schedule: crate::RotationSchedule,
            ) -> InterfaceResult<()>;
            fn supports_key_dates(&self) -> bool;
            async fn set_key_label(
                &self,
                slot_id: usize,
                key_id: &[u8],
                label: &str,
            ) -> InterfaceResult<()>;
            fn hsm_lib(&self) -> Option<&'static dyn std::any::Any> { None }
        }
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    fn test_metadata(id: &str, tags: HashSet<String>) -> KeyMetadata {
        KeyMetadata {
            rotation_schedule: None,
            key_type: KeyType::AesKey,
            key_length_in_bits: 256,
            sensitive: false,
            id: id.to_owned(),
            label: String::new(),
            tags,
            curve: None,
            start_date: None,
            end_date: None,
            rotate_name: None,
            rotate_generation: None,
            usage: None,
            hss: None,
        }
    }

    #[test]
    fn test_tag_filter_compatible() {
        let mut attrs = Attributes::default();
        let set_tags = attrs.set_tags("cosmian", HashSet::from(["bench".to_owned()]));
        assert!(set_tags.is_ok(), "setting test tags failed: {set_tags:?}");
        let compatibility = check_basic_compatibility("cosmian", &attrs, None);
        assert!(
            compatibility.is_ok(),
            "tag filters should be compatible with HSM searches: {compatibility:?}"
        );
    }

    #[tokio::test]
    async fn test_encrypt_forwards_caller_aes_gcm_iv_to_the_hsm() {
        let mut mock = MockHsm::new();
        mock.expect_get_supported_algorithms()
            .return_once(|_| Ok(vec![CryptoAlgorithm::AesGcm]));
        mock.expect_encrypt().times(1).returning(
            |slot_id, key_id, algorithm, data, iv_counter_nonce| {
                assert_eq!(slot_id, 7);
                assert_eq!(key_id, b"key");
                assert!(matches!(algorithm, CryptoAlgorithm::AesGcm));
                assert_eq!(data, b"hello");
                assert_eq!(iv_counter_nonce, &[7_u8; 12][..]);
                Ok(EncryptedContent {
                    ciphertext: vec![1, 2, 3],
                    iv: Some(vec![7_u8; 12]),
                    tag: Some(vec![9_u8; 16]),
                    cryptographic_algorithm: None,
                })
            },
        );
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let content = store
            .encrypt(
                "hsm::7::key",
                b"hello",
                Some(CryptoAlgorithm::AesGcm),
                None,
                Some(&[7_u8; 12]),
            )
            .await;
        assert!(
            content.is_ok(),
            "a caller-supplied GCM IV must reach the HSM: {content:?}"
        );
        let Ok(content) = content else {
            return;
        };
        assert_eq!(
            content.cryptographic_algorithm,
            Some(CryptoAlgorithm::AesGcm)
        );
        assert_eq!(content.iv, Some(vec![7_u8; 12]));
    }

    #[tokio::test]
    async fn test_find_requires_all_requested_tags() {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .return_once(|| Ok(vec![7]));
        mock.expect_find()
            .return_once(|_, _| Ok(vec![b"matching".to_vec(), b"partial".to_vec()]));
        mock.expect_get_key_metadata().returning(|_, key_id| {
            let tags = if key_id == b"matching" {
                HashSet::from(["bench".to_owned(), "disk".to_owned()])
            } else {
                HashSet::from(["bench".to_owned()])
            };
            Ok(Some(test_metadata("key", tags)))
        });
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let mut attrs = Attributes::default();
        let set_tags = attrs.set_tags(
            "cosmian",
            HashSet::from(["bench".to_owned(), "disk".to_owned()]),
        );
        assert!(set_tags.is_ok(), "setting test tags failed: {set_tags:?}");
        let found = store
            .find(Some(&attrs), None, &UserId::from("admin"), false, "cosmian")
            .await;
        assert!(found.is_ok(), "tagged HSM search failed: {found:?}");
        let Ok(found) = found else {
            return;
        };

        assert_eq!(found.len(), 1);
        assert_eq!(
            found.first().map(|(uid, _, _)| uid.as_str()),
            Some("hsm::7::matching")
        );
    }

    /// KMIP 2.1 §4.55: a key created without `Sensitive` is not sensitive; an explicit value
    /// is passed to the HSM unchanged.
    #[tokio::test]
    async fn test_create_key_sensitive_follows_the_request() {
        for (requested, expected) in [(None, false), (Some(true), true), (Some(false), false)] {
            let mut mock = MockHsm::new();
            mock.expect_create_key()
                .withf(move |_, _, _, _, sensitive, _| *sensitive == expected)
                .times(1)
                .returning(|_, _, _, _, _, _| Ok(()));
            let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
            let attributes = Attributes {
                cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
                cryptographic_length: Some(256),
                sensitive: requested,
                ..Attributes::default()
            };
            let object = build_sensitive_stub_object(&test_metadata("key", HashSet::new()));
            let created = store
                .create(
                    Some("hsm::1::key".to_owned()),
                    &UserId::from("admin"),
                    &object,
                    &attributes,
                    &HashSet::new(),
                    "",
                )
                .await;
            assert!(created.is_ok(), "{requested:?}: {created:?}");
        }
    }

    /// With granted uids, the store looks up only those keys (no device enumeration: the mock
    /// has no `find`/`get_available_slot_list` expectation) and stops at the limit.
    #[tokio::test]
    async fn test_find_with_granted_uids_does_not_enumerate_and_honours_limit() {
        let mut mock = MockHsm::new();
        mock.expect_get_key_metadata().returning(|slot, key_id| {
            Ok((slot == 1 && key_id != b"gone").then(|| test_metadata("key", HashSet::new())))
        });
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let granted = Arc::new(BTreeSet::from(
            [
                "hsm::1::a",
                "hsm::1::b",
                "hsm::1::gone",
                "hsm2::1::other",
                "not-an-hsm-uid",
            ]
            .map(str::to_owned),
        ));
        let user = UserId::from("user");
        let find = |limit| {
            let options = FindOptions {
                limit,
                hsm_granted_uids: Some(granted.clone()),
                ..FindOptions::default()
            };
            let (store, user) = (&store, &user);
            async move {
                store
                    .find_with_options(None, None, user, false, "cosmian", &options)
                    .await
                    .map(|rows| rows.into_iter().map(|(uid, _, _)| uid).collect::<Vec<_>>())
            }
        };
        let all = find(None).await;
        assert!(
            matches!(&all, Ok(uids) if uids == &["hsm::1::a", "hsm::1::b"]),
            "{all:?}"
        );
        let first = find(Some(1)).await;
        assert!(
            matches!(&first, Ok(uids) if uids == &["hsm::1::a"]),
            "{first:?}"
        );
    }

    /// The caller administers this store's instance: the granted uids are ignored and the device
    /// is enumerated, whereas another instance's admin prefix leaves the lookup restricted.
    #[tokio::test]
    async fn test_find_with_granted_uids_enumerates_for_an_admin_prefix() {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .return_once(|| Ok(vec![2]));
        mock.expect_find()
            .return_once(|_, _| Ok(vec![b"a".to_vec(), b"b".to_vec()]));
        mock.expect_get_key_metadata()
            .returning(|_, _| Ok(Some(test_metadata("key", HashSet::new()))));
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let user = UserId::from("user");
        let find = |admin_prefix: &str| {
            let options = FindOptions {
                hsm_granted_uids: Some(Arc::new(BTreeSet::new())),
                hsm_admin_prefixes: Arc::new(BTreeSet::from([admin_prefix.to_owned()])),
                ..FindOptions::default()
            };
            let (store, user) = (&store, &user);
            async move {
                store
                    .find_with_options(None, None, user, false, "cosmian", &options)
                    .await
                    .map(|rows| rows.len())
            }
        };
        let other = find("hsm::other").await;
        assert!(matches!(other, Ok(0)), "{other:?}");
        let own = find("hsm").await;
        assert!(matches!(own, Ok(2)), "{own:?}");
    }

    /// Without granted uids, enumeration stops reading metadata once the limit is reached.
    #[tokio::test]
    async fn test_find_with_limit_stops_enumeration() {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .return_once(|| Ok(vec![2]));
        mock.expect_find()
            .return_once(|_, _| Ok(vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]));
        mock.expect_get_key_metadata()
            .times(2)
            .returning(|_, _| Ok(Some(test_metadata("key", HashSet::new()))));
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let options = FindOptions {
            limit: Some(2),
            ..FindOptions::default()
        };
        let found = store
            .find_all_with_options(None, None, "cosmian", &options)
            .await;
        assert!(matches!(&found, Ok(rows) if rows.len() == 2), "{found:?}");
    }

    #[tokio::test]
    async fn test_list_and_retrieve_tags_use_hsm_metadata() {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .return_once(|| Ok(vec![3]));
        mock.expect_find()
            .return_once(|_, _| Ok(vec![b"key".to_vec()]));
        mock.expect_get_key_metadata().times(2).returning(|_, _| {
            Ok(Some(test_metadata(
                "key",
                HashSet::from(["bench".to_owned(), "disk".to_owned()]),
            )))
        });

        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let requested = HashSet::from(["bench".to_owned()]);
        let uids = store.list_uids_for_tags(&requested).await;
        assert!(uids.is_ok(), "listing HSM tags failed: {uids:?}");
        let Ok(uids) = uids else {
            return;
        };
        assert_eq!(uids, HashSet::from(["hsm::3::key".to_owned()]));
        let retrieved = store.retrieve_tags("hsm::3::key").await;
        assert!(
            retrieved.is_ok(),
            "retrieving HSM tags failed: {retrieved:?}"
        );
        assert_eq!(
            retrieved.ok(),
            Some(HashSet::from(["bench".to_owned(), "disk".to_owned()]))
        );
    }

    /// An explicit RSA algorithm on a private-key UID must still encrypt with the public half.
    #[tokio::test]
    async fn test_explicit_rsa_algorithm_on_private_uid_uses_public_key() -> InterfaceResult<()> {
        let mut mock = MockHsm::new();
        mock.expect_get_supported_algorithms()
            .returning(|_| Ok(vec![CryptoAlgorithm::RsaOaepSha256]));
        mock.expect_get_key_type().returning(|_, key_id| {
            Ok(Some(if key_id == b"k" {
                KeyType::RsaPrivateKey
            } else {
                KeyType::RsaPublicKey
            }))
        });
        mock.expect_encrypt()
            .withf(|_, key_id, algorithm, _, _| {
                key_id == b"k_pk" && *algorithm == CryptoAlgorithm::RsaOaepSha256
            })
            .times(1)
            .returning(|_, _, _, _, _| Ok(EncryptedContent::default()));
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        store
            .encrypt(
                "hsm::1::k",
                b"data",
                Some(CryptoAlgorithm::RsaOaepSha256),
                None,
                None,
            )
            .await?;
        Ok(())
    }

    #[test]
    fn test_exported_object_preserves_hsm_tags() {
        let hsm_object = HsmObject::new(
            KeyMaterial::AesKey(Zeroizing::new(vec![0; 32])),
            "key".to_owned(),
            HashSet::from(["bench".to_owned()]),
        );
        let object = to_object_with_metadata(&hsm_object, "hsm::0::key", "admin", "cosmian");
        assert!(object.is_ok(), "HSM object conversion failed");
        let Ok(object) = object else {
            return;
        };
        let tags = object.attributes().get_tags("cosmian");
        assert!(tags.contains("bench"));
        assert!(tags.contains(SYSTEM_TAG_SYMMETRIC_KEY));
    }

    /// Locate with a Name filter must not match any HSM key (issue #935):
    /// HSM keys have no KMIP Name, so the filter should yield empty results
    /// rather than silently ignoring the Name and leaking internal keys.
    #[test]
    fn test_name_filter_rejected_for_hsm() {
        let attrs = Attributes {
            name: Some(vec![Name {
                name_value: "test-duplicate".to_owned(),
                name_type: NameType::UninterpretedTextString,
            }]),
            ..Default::default()
        };

        let result = check_basic_compatibility("cosmian", &attrs, None);
        assert!(
            matches!(&result, Err(InterfaceError::Default(msg)) if msg.contains("test-duplicate")),
            "Expected name attribute to be rejected for HSM, got: {result:?}"
        );
    }

    #[test]
    fn test_vendor_attribute_filter_rejected_for_hsm() {
        let mut attrs = Attributes::default();
        attrs.add_vendor_attribute(cosmian_kmip::kmip_2_1::kmip_types::VendorAttribute {
            vendor_identification: "acme".to_owned(),
            attribute_name: "department".to_owned(),
            attribute_value: VendorAttributeValue::TextString("finance".to_owned()),
        });
        let result = check_basic_compatibility("cosmian", &attrs, None);
        assert!(
            matches!(&result, Err(InterfaceError::Default(msg)) if msg.contains("department")),
            "Expected vendor attributes to be rejected for HSM, got: {result:?}"
        );
    }

    /// A date range cannot be honoured: the HSM is not even queried (the mock has no
    /// expectation, so any call would fail the test) and nothing matches.
    #[tokio::test]
    async fn test_date_range_filter_returns_nothing_for_hsm() {
        use cosmian_kmip::kmip_2_1::kmip_operations::LocateDateRange;
        let store = HsmStore::new(
            Arc::new(MockHsm::new()),
            &["admin".to_owned()],
            "cosmian",
            "hsm",
        );
        let options = FindOptions {
            date_ranges: vec![LocateDateRange {
                attribute_name: "ActivationDate".to_owned(),
                start: time::OffsetDateTime::UNIX_EPOCH,
                end: time::OffsetDateTime::UNIX_EPOCH,
            }],
            ..FindOptions::default()
        };
        let found = store
            .find_matching(None, None, "cosmian", &options)
            .await
            .expect("find_matching");
        assert_eq!(found.len(), 0);
    }

    /// Locate with no Name filter should be compatible (basic `SymmetricKey` search).
    #[test]
    fn test_no_name_filter_compatible() {
        use cosmian_kmip::kmip_2_1::kmip_objects::ObjectType;
        let attrs = Attributes {
            object_type: Some(ObjectType::SymmetricKey),
            ..Default::default()
        };

        let result = check_basic_compatibility("cosmian", &attrs, None);
        assert!(
            result.is_ok(),
            "Expected ObjectType-only filter to be compatible with HSM, got: {result:?}"
        );
    }

    /// `count_all_non_destroyed` must equal `count_non_destroyed_keys` for an `HsmStore`
    /// because all objects present on an HSM are non-destroyed key material by definition.
    ///
    /// Uses a `MockHsm` with two slots (3 + 2 keys) to verify that both methods return 5
    /// and that `count_all_non_destroyed` is not hard-coded to 0.
    #[tokio::test]
    async fn test_count_all_non_destroyed_delegates_to_count_non_destroyed_keys()
    -> InterfaceResult<()> {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .returning(|| Ok(vec![0, 1]));
        mock.expect_find()
            .returning(|slot_id, _filter| match slot_id {
                0 => Ok(vec![vec![0], vec![1], vec![2]]), // 3 keys in slot 0
                1 => Ok(vec![vec![0], vec![1]]),          // 2 keys in slot 1
                _ => Ok(vec![]),
            });

        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");

        let via_all = store.count_all_non_destroyed().await?;
        let via_keys = store.count_non_destroyed_keys().await?;

        if via_all != 5 {
            return Err(InterfaceError::Default(format!(
                "count_all_non_destroyed should return 5 (3+2), got {via_all}"
            )));
        }
        if via_all != via_keys {
            return Err(InterfaceError::Default(format!(
                "count_all_non_destroyed ({via_all}) must equal count_non_destroyed_keys \
                 ({via_keys}) for HsmStore"
            )));
        }
        Ok(())
    }

    /// A slot whose typed `find` fails is skipped: its keys must appear neither in the typed
    /// buckets nor in `Unknown` (regression: they used to be counted as `Unknown`).
    #[tokio::test]
    async fn test_key_inventory_skips_slot_with_failed_typed_query() -> InterfaceResult<()> {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .returning(|| Ok(vec![0, 1]));
        mock.expect_find()
            .returning(|slot_id, filter| match (slot_id, filter) {
                (0, HsmObjectFilter::Any) => Ok(vec![vec![0]; 5]),
                (0, HsmObjectFilter::AesKey) => {
                    Err(InterfaceError::Default("typed find failed".to_owned()))
                }
                (0, HsmObjectFilter::RsaPublicKey) => Ok(vec![vec![0]; 3]),
                (1, HsmObjectFilter::Any) => Ok(vec![vec![0]; 4]),
                (1, HsmObjectFilter::AesKey) => Ok(vec![vec![0]; 2]),
                (1, HsmObjectFilter::RsaPrivateKey) => Ok(vec![vec![0]]),
                _ => Ok(vec![]),
            });
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");

        let mut got: Vec<(String, Option<String>, u64)> = store
            .key_inventory()
            .await?
            .into_iter()
            .map(|(bucket, count)| (bucket.object_type, bucket.algorithm, count))
            .collect();
        got.sort();
        let expected = vec![
            ("PrivateKey".to_owned(), Some("RSA".to_owned()), 1),
            ("SymmetricKey".to_owned(), Some("AES".to_owned()), 2),
            ("Unknown".to_owned(), None, 1),
        ];
        if got != expected {
            return Err(InterfaceError::Default(format!(
                "key_inventory must only count the healthy slot: expected {expected:?}, got {got:?}"
            )));
        }
        Ok(())
    }

    /// An unsupported key pair algorithm (ML-DSA) on an `hsm::` id is refused with a message that
    /// names the algorithm, not a generic "RSA only" error.
    #[tokio::test]
    async fn test_atomic_create_of_an_unsupported_keypair_names_the_algorithm()
    -> InterfaceResult<()> {
        let store = HsmStore::new(
            Arc::new(MockHsm::new()),
            &["admin".to_owned()],
            "cosmian",
            "hsm",
        );
        let attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::MLDSA_44),
            ..Attributes::default()
        };
        let object = cosmian_kmip::kmip_2_1::kmip_objects::Object::PrivateKey(
            cosmian_kmip::kmip_2_1::kmip_objects::PrivateKey {
                key_block: cosmian_kmip::kmip_2_1::kmip_data_structures::KeyBlock {
                    key_format_type: cosmian_kmip::kmip_2_1::kmip_types::KeyFormatType::PKCS8,
                    key_compression_type: None,
                    key_value: None,
                    cryptographic_algorithm: None,
                    cryptographic_length: None,
                    key_wrapping_data: None,
                },
            },
        );
        let operation = crate::AtomicOperation::Create((
            "hsm::0::k".to_owned(),
            UserId::from("admin"),
            object,
            attributes,
            HashSet::new(),
            String::new(),
        ));
        let Err(InterfaceError::InvalidRequest(message)) =
            store.atomic(&UserId::from("admin"), &[operation]).await
        else {
            return Err(InterfaceError::Default(
                "an ML-DSA key pair must be refused by the HSM store".to_owned(),
            ));
        };
        if !(message.contains("MLDSA_44") && message.contains("RSA")) {
            return Err(InterfaceError::Default(format!(
                "the error must name the algorithm and what is supported: {message}"
            )));
        }
        Ok(())
    }

    /// An HSS/LMS private key creation on an `hsm::` id reaches the HSM with the parameter set of
    /// the `hss-parameters` vendor attribute, `8 * m` bits, and always sensitive; without the
    /// vendor attribute it is refused before reaching the HSM.
    #[cfg(feature = "non-fips")]
    #[tokio::test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "tests: a panic is the failure signal"
    )]
    async fn test_atomic_create_hss_keypair_is_sensitive_with_parameters() -> InterfaceResult<()> {
        use cosmian_kmip::kmip_2_1::extra::hss::{HssParameters, VENDOR_ATTR_HSS_PARAMETERS};

        let text = "LMS_SHA256_M24_H10/LMOTS_SHA256_N24_W4,LMS_SHA256_M24_H5/LMOTS_SHA256_N24_W8";
        let parameters: HssParameters = text
            .parse()
            .map_err(|e: cosmian_kmip::KmipError| InterfaceError::Default(e.to_string()))?;
        let mut mock = MockHsm::new();
        mock.expect_create_keypair()
            .withf(move |slot, ids, algorithm, bits, sensitive, _tags| {
                *slot == 0
                    && ids.private == b"k"
                    && matches!(algorithm, HsmKeypairAlgorithm::Hss(p) if *p == parameters)
                    && *bits == 192
                    && *sensitive
            })
            .times(1)
            .returning(|_, _, _, _, _, _| Ok(()));
        mock.expect_supports_key_dates().return_const(false);
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let object = Object::PrivateKey(cosmian_kmip::kmip_2_1::kmip_objects::PrivateKey {
            key_block: cosmian_kmip::kmip_2_1::kmip_data_structures::KeyBlock {
                key_format_type: KeyFormatType::Raw,
                key_compression_type: None,
                key_value: None,
                cryptographic_algorithm: None,
                cryptographic_length: None,
                key_wrapping_data: None,
            },
        });
        let create = |attributes: Attributes| {
            crate::AtomicOperation::Create((
                "hsm::0::k".to_owned(),
                UserId::from("admin"),
                object.clone(),
                attributes,
                HashSet::new(),
                String::new(),
            ))
        };
        let without_parameters = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::HSS_LMS),
            cryptographic_length: Some(192),
            sensitive: Some(false),
            ..Attributes::default()
        };
        let mut with_parameters = without_parameters.clone();
        with_parameters.set_vendor_attribute(
            "cosmian",
            VENDOR_ATTR_HSS_PARAMETERS,
            VendorAttributeValue::TextString(text.to_owned()),
        );
        let admin = UserId::from("admin");
        let Err(InterfaceError::InvalidRequest(message)) =
            store.atomic(&admin, &[create(without_parameters)]).await
        else {
            return Err(InterfaceError::Default(
                "an HSS key pair without parameters must be refused".to_owned(),
            ));
        };
        assert!(message.contains(VENDOR_ATTR_HSS_PARAMETERS), "{message}");
        let ids = store.atomic(&admin, &[create(with_parameters)]).await?;
        assert_eq!(ids, ["hsm::0::k", "hsm::0::k_pk"]);
        Ok(())
    }

    /// A sensitive HSS/LMS private key reports its remaining signatures as Usage Limits, the
    /// Total being the capacity of the parameter set (`2^(5+5)`).
    #[cfg(feature = "non-fips")]
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "tests: a panic is the failure signal"
    )]
    fn test_hss_stub_attributes_report_usage_limits() -> InterfaceResult<()> {
        use cosmian_kmip::kmip_2_1::kmip_types::{UsageLimits, UsageLimitsUnit};

        use crate::HssKeyState;

        let parameters = "LMS_SHA256_M32_H5/LMOTS_SHA256_N32_W8,LMS_SHA256_M32_H5/\
                          LMOTS_SHA256_N32_W8"
            .parse()
            .map_err(|e: cosmian_kmip::KmipError| InterfaceError::Default(e.to_string()))?;
        let meta = KeyMetadata {
            key_type: KeyType::HssPrivateKey,
            sensitive: true,
            hss: Some(HssKeyState {
                parameters,
                keys_remaining: Some(1000),
            }),
            ..test_metadata("k", HashSet::new())
        };
        let attributes = build_sensitive_stub_attributes(&meta);
        assert_eq!(
            attributes.cryptographic_algorithm,
            Some(CryptographicAlgorithm::HSS_LMS)
        );
        assert_eq!(attributes.object_type, Some(ObjectType::PrivateKey));
        assert_eq!(attributes.sensitive, Some(true));
        assert_eq!(
            attributes.usage_limits,
            Some(UsageLimits {
                usage_limits_unit: UsageLimitsUnit::Object,
                usage_limits_count: Some(1000),
                usage_limits_total: 1024,
            })
        );
        let object = build_sensitive_stub_object(&meta);
        assert_eq!(object.object_type(), ObjectType::PrivateKey);
        assert_eq!(
            object
                .attributes()
                .ok()
                .and_then(|a| a.usage_limits.clone()),
            attributes.usage_limits
        );
        Ok(())
    }

    #[test]
    fn test_hsm_object_filter_accepts_ecdh_filters() {
        let attrs = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::ECDH),
            object_type: Some(ObjectType::PublicKey),
            ..Default::default()
        };

        assert!(matches!(
            HsmObjectFilter::try_from(&attrs),
            Ok(HsmObjectFilter::EcPublicKey)
        ));
    }

    #[test]
    fn test_ec_domain_parameters_leave_qlength_unset() {
        let params = super::ec_domain_parameters_for_curve(EcCurve::P384);
        assert_eq!(params.qlength, None);
        assert_eq!(params.recommended_curve, Some(RecommendedCurve::P384));
    }

    #[tokio::test]
    async fn test_retrieve_non_sensitive_export_error_is_propagated() {
        let mut mock = MockHsm::new();
        mock.expect_export()
            .return_once(|_, _| Err(InterfaceError::Default("export failed".to_owned())));
        mock.expect_get_key_metadata().return_once(|_, _| {
            Ok(Some(KeyMetadata {
                rotation_schedule: None,
                key_type: KeyType::EcPrivateKey,
                key_length_in_bits: 256,
                sensitive: false,
                id: "key".to_owned(),
                label: String::new(),
                tags: HashSet::new(),
                curve: Some(EcCurve::P256),
                start_date: None,
                end_date: None,
                rotate_name: None,
                rotate_generation: None,
                usage: None,
                hss: None,
            }))
        });

        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let result = store.retrieve("hsm::1::key").await;

        assert!(matches!(
            result,
            Err(InterfaceError::Default(ref msg)) if msg == "export failed"
        ));
    }

    /// `retrieve_state` must not export the key: the mock fails the test if `export` is called.
    #[tokio::test]
    async fn test_retrieve_state_reads_metadata_only() {
        let mut mock = MockHsm::new();
        mock.expect_get_key_metadata().return_once(|_, _| {
            Ok(Some(KeyMetadata {
                rotation_schedule: None,
                key_type: KeyType::AesKey,
                key_length_in_bits: 256,
                sensitive: false,
                id: "key".to_owned(),
                label: String::new(),
                tags: HashSet::new(),
                curve: None,
                start_date: None,
                end_date: None,
                rotate_name: None,
                rotate_generation: None,
                usage: None,
                hss: None,
            }))
        });
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let (state, attributes) = store
            .retrieve_state("hsm::1::key")
            .await
            .expect("metadata read")
            .expect("key exists");
        assert_eq!(state, State::Active);
        assert_eq!(attributes.object_type, Some(ObjectType::SymmetricKey));
        assert_eq!(
            attributes.cryptographic_algorithm,
            Some(CryptographicAlgorithm::AES)
        );
    }

    #[tokio::test]
    async fn test_retrieve_sensitive_export_error_falls_back_to_stub() {
        let mut mock = MockHsm::new();
        mock.expect_export()
            .return_once(|_, _| Err(InterfaceError::Default("sensitive".to_owned())));
        mock.expect_get_key_metadata().return_once(|_, _| {
            Ok(Some(KeyMetadata {
                rotation_schedule: None,
                key_type: KeyType::EcPrivateKey,
                key_length_in_bits: 256,
                sensitive: true,
                id: "key".to_owned(),
                label: "CKTAG1:6b6579".to_owned(),
                tags: HashSet::new(),
                curve: Some(EcCurve::P256),
                start_date: None,
                end_date: None,
                rotate_name: None,
                rotate_generation: None,
                usage: None,
                hss: None,
            }))
        });

        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let result = store.retrieve("hsm::1::key").await;
        assert!(result.is_ok());
        let Ok(result) = result else {
            return;
        };
        assert!(result.is_some());
        let Some(owm) = result else {
            return;
        };

        assert_eq!(owm.attributes().sensitive, Some(true));
        assert_eq!(owm.attributes().object_type, Some(ObjectType::PrivateKey));
        assert_eq!(
            owm.attributes()
                .get_vendor_attribute_value("cosmian", VENDOR_ATTR_HSM_LABEL),
            Some(&VendorAttributeValue::TextString(
                "CKTAG1:6b6579".to_owned()
            ))
        );
    }

    #[tokio::test]
    async fn test_retrieve_usage_mask_from_hsm_flags() {
        let mut mock = MockHsm::new();
        mock.expect_export().return_once(|_, _| {
            Ok(Some(HsmObject::new(
                KeyMaterial::AesKey(Zeroizing::new(vec![0; 32])),
                "key".to_owned(),
                HashSet::new(),
            )))
        });
        mock.expect_get_key_metadata().return_once(|_, _| {
            Ok(Some(KeyMetadata {
                rotation_schedule: None,
                usage: Some(KeyUsageFlags::ENCRYPT | KeyUsageFlags::VERIFY),
                label: "CKTAG1:6b6579".to_owned(),
                ..test_metadata("key", HashSet::new())
            }))
        });

        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let Ok(Some(owm)) = store.retrieve("hsm::1::key").await else {
            panic!("retrieve must return the exported key");
        };
        let expected = Some(CryptographicUsageMask::Encrypt | CryptographicUsageMask::MACVerify);
        assert_eq!(owm.attributes().cryptographic_usage_mask, expected);
        let Ok(key_attrs) = owm.object().attributes() else {
            panic!("key block must carry attributes");
        };
        assert_eq!(key_attrs.cryptographic_usage_mask, expected);
        assert_eq!(
            owm.attributes()
                .get_vendor_attribute_value("cosmian", VENDOR_ATTR_HSM_LABEL),
            Some(&VendorAttributeValue::TextString(
                "CKTAG1:6b6579".to_owned()
            ))
        );
    }

    #[test]
    fn test_usage_mask_from_flags_rsa() {
        let flags = KeyUsageFlags::DECRYPT | KeyUsageFlags::SIGN | KeyUsageFlags::UNWRAP;
        assert_eq!(
            usage_mask_from_flags(&KeyType::RsaPrivateKey, flags),
            CryptographicUsageMask::Decrypt
                | CryptographicUsageMask::Sign
                | CryptographicUsageMask::UnwrapKey
        );
        assert_eq!(
            usage_mask_from_flags(&KeyType::RsaPublicKey, KeyUsageFlags::empty()),
            CryptographicUsageMask::empty()
        );
    }

    #[test]
    fn test_sensitive_stub_usage_mask_from_hsm_flags() {
        let meta = KeyMetadata {
            rotation_schedule: None,
            sensitive: true,
            usage: Some(KeyUsageFlags::ENCRYPT | KeyUsageFlags::SIGN),
            ..test_metadata("key", HashSet::new())
        };
        assert_eq!(
            build_sensitive_stub_attributes(&meta).cryptographic_usage_mask,
            Some(CryptographicUsageMask::Encrypt | CryptographicUsageMask::MACGenerate)
        );
    }

    #[test]
    fn test_sensitive_stub_usage_mask_falls_back_without_flags() {
        let meta = KeyMetadata {
            rotation_schedule: None,
            sensitive: true,
            ..test_metadata("key", HashSet::new())
        };
        assert_eq!(
            build_sensitive_stub_attributes(&meta).cryptographic_usage_mask,
            Some(
                CryptographicUsageMask::Encrypt
                    | CryptographicUsageMask::Decrypt
                    | CryptographicUsageMask::WrapKey
                    | CryptographicUsageMask::UnwrapKey
                    | CryptographicUsageMask::KeyAgreement
            )
        );
    }

    #[test]
    fn test_hsm_object_filter_accepts_eddsa_filters() {
        for algorithm in [
            CryptographicAlgorithm::Ed25519,
            CryptographicAlgorithm::Ed448,
        ] {
            let attrs = Attributes {
                cryptographic_algorithm: Some(algorithm),
                object_type: Some(ObjectType::PrivateKey),
                ..Default::default()
            };

            assert!(matches!(
                HsmObjectFilter::try_from(&attrs),
                Ok(HsmObjectFilter::EcPrivateKey)
            ));
        }
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn test_sensitive_x25519_stub_preserves_ecdh_metadata() {
        let meta = KeyMetadata {
            rotation_schedule: None,
            key_type: KeyType::EcPrivateKey,
            key_length_in_bits: 256,
            sensitive: true,
            id: "x25519".to_owned(),
            label: String::new(),
            tags: HashSet::new(),
            curve: Some(EcCurve::X25519),
            start_date: None,
            end_date: None,
            rotate_name: None,
            rotate_generation: None,
            usage: None,
            hss: None,
        };

        let attrs = build_sensitive_stub_attributes(&meta);
        assert_eq!(
            attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::ECDH)
        );
        assert_eq!(
            attrs.cryptographic_usage_mask,
            Some(CryptographicUsageMask::DeriveKey)
        );
        assert_eq!(
            attrs.key_format_type,
            Some(KeyFormatType::TransparentECPrivateKey)
        );
        assert_eq!(
            attrs
                .cryptographic_domain_parameters
                .and_then(|params| params.recommended_curve),
            Some(RecommendedCurve::CURVE25519)
        );
        let object = build_sensitive_stub_object(&meta);
        assert!(matches!(object, Object::PrivateKey(_)));
        let Object::PrivateKey(private_key) = object else {
            return;
        };
        assert_eq!(
            private_key.key_block.cryptographic_algorithm,
            Some(CryptographicAlgorithm::ECDH)
        );
        assert!(matches!(
            private_key.key_block.key_value.as_ref(),
            Some(KeyValue::Structure {
                key_material: KmipKeyMaterial::TransparentECPrivateKey {
                    recommended_curve: RecommendedCurve::CURVE25519,
                    ..
                },
                ..
            })
        ));
    }

    #[test]
    fn test_to_object_with_metadata_preserves_eddsa_algorithm() {
        let hsm_object = HsmObject::new(
            KeyMaterial::EcPrivateKey(EcPrivateKeyMaterial {
                curve: EcCurve::Ed25519,
                d: Zeroizing::new(vec![1; 32]),
            }),
            "[]".to_owned(),
            HashSet::new(),
        );
        let owm_result =
            to_object_with_metadata(&hsm_object, "hsm::1::ed25519", "admin", "cosmian");
        assert!(owm_result.is_ok());
        let Ok(owm) = owm_result else {
            return;
        };
        let attrs = owm.attributes();
        assert_eq!(
            attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::Ed25519)
        );
        assert_eq!(
            attrs.key_format_type,
            Some(KeyFormatType::TransparentECPrivateKey)
        );
        assert_eq!(
            attrs
                .cryptographic_domain_parameters
                .as_ref()
                .and_then(|params| params.recommended_curve),
            Some(RecommendedCurve::CURVEED25519)
        );
    }

    /// `CryptoOracle::sign` must reject a key type that is not an RSA or EC private key before
    /// ever reaching the HSM's real sign call, enforced by `resolve_algorithm` returning an
    /// `Err`.
    #[tokio::test]
    async fn test_sign_rejects_non_signing_key_type() -> InterfaceResult<()> {
        let mut mock = MockHsm::new();
        mock.expect_sign_with_metadata().returning(
            |_slot_id, _key_id, resolve_algorithm, _data| {
                let metadata = SigningKeyMetadata {
                    key_type: KeyType::AesKey,
                    curve: None,
                };
                resolve_algorithm(&metadata)?;
                Ok(vec![])
            },
        );
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");

        let result = store.sign("hsm::0::key1", b"data", None, false).await;

        if !matches!(result, Err(InterfaceError::InvalidRequest(_))) {
            return Err(InterfaceError::Default(format!(
                "expected an InvalidRequest error for a non-signing key type, got: {result:?}"
            )));
        }
        Ok(())
    }

    /// `CryptoOracle::signature_verify` must delegate to `HSM::verify_with_metadata` for an RSA
    /// public key, closing the previously-unconditional `InterfaceError::NotSupported` gap.
    #[tokio::test]
    async fn test_signature_verify_delegates_to_hsm_verify() -> InterfaceResult<()> {
        let mut mock = MockHsm::new();
        mock.expect_verify_with_metadata().returning(
            |_slot_id, _key_id, resolve_algorithm, _data, _signature| {
                let metadata = SigningKeyMetadata {
                    key_type: KeyType::RsaPublicKey,
                    curve: None,
                };
                resolve_algorithm(&metadata)?;
                Ok(true)
            },
        );

        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");

        let valid = store
            .signature_verify("hsm::0::key1", b"data", b"signature", None, false)
            .await?;

        if !valid {
            return Err(InterfaceError::Default(
                "expected signature_verify to report a valid signature".to_owned(),
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_signature_verify_preserves_digested_data() -> InterfaceResult<()> {
        let mut mock = MockHsm::new();
        mock.expect_verify_with_metadata().returning(
            |_slot_id, _key_id, resolve_algorithm, _data, _signature| {
                let metadata = SigningKeyMetadata {
                    key_type: KeyType::EcPublicKey,
                    curve: Some(EcCurve::P256),
                };
                let algorithm = resolve_algorithm(&metadata)?;
                if matches!(
                    algorithm,
                    SigningAlgorithm::Ecdsa {
                        prehashed: true,
                        ..
                    }
                ) {
                    Ok(true)
                } else {
                    Err(InterfaceError::Default(format!(
                        "expected prehashed ECDSA verification, got {algorithm:?}"
                    )))
                }
            },
        );
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let parameters = CryptographicParameters {
            digital_signature_algorithm: Some(DigitalSignatureAlgorithm::ECDSAWithSHA256),
            ..CryptographicParameters::default()
        };

        let valid = store
            .signature_verify(
                "hsm::0::key1",
                &[0_u8; 32],
                b"signature",
                Some(&parameters),
                true,
            )
            .await?;
        if !valid {
            return Err(InterfaceError::Default(
                "expected a valid prehashed ECDSA signature".to_owned(),
            ));
        }
        Ok(())
    }

    /// `CryptoOracle::signature_verify` must reject a non-RSA/EC key type before ever reaching
    /// the HSM's real verify call, enforced by `resolve_algorithm` returning an `Err`.
    #[tokio::test]
    async fn test_signature_verify_rejects_non_rsa_key_type() -> InterfaceResult<()> {
        let mut mock = MockHsm::new();
        mock.expect_verify_with_metadata().returning(
            |_slot_id, _key_id, resolve_algorithm, _data, _signature| {
                let metadata = SigningKeyMetadata {
                    key_type: KeyType::AesKey,
                    curve: None,
                };
                resolve_algorithm(&metadata)?;
                Ok(true)
            },
        );
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");

        let result = store
            .signature_verify("hsm::0::key1", b"data", b"signature", None, false)
            .await;

        if !matches!(result, Err(InterfaceError::InvalidRequest(_))) {
            return Err(InterfaceError::Default(format!(
                "expected an InvalidRequest error for a non-RSA key type, got: {result:?}"
            )));
        }
        Ok(())
    }

    /// `CryptoOracle::mac` must delegate to `HSM::mac_with_metadata` for a symmetric key,
    /// closing the previously-unconditional `InterfaceError::NotSupported` gap (issue #1215).
    #[tokio::test]
    async fn test_mac_delegates_to_hsm_mac_with_metadata() -> InterfaceResult<()> {
        let mut mock = MockHsm::new();
        mock.expect_mac_with_metadata()
            .returning(|_slot_id, _key_id, resolve_algorithm, _data| {
                let metadata = MacKeyMetadata {
                    key_type: KeyType::AesKey,
                };
                let algorithm = resolve_algorithm(&metadata)?;
                if algorithm == MacAlgorithm::HmacSha256 {
                    Ok(vec![1, 2, 3, 4])
                } else {
                    Err(InterfaceError::Default(format!(
                        "expected HmacSha256, got {algorithm:?}"
                    )))
                }
            });
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let parameters = CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..CryptographicParameters::default()
        };

        let mac_data = store
            .mac("hsm::0::key1", b"data", Some(&parameters))
            .await?;

        if mac_data != vec![1, 2, 3, 4] {
            return Err(InterfaceError::Default(format!(
                "expected mac data [1,2,3,4], got {mac_data:?}"
            )));
        }
        Ok(())
    }

    /// `CryptoOracle::mac` must reject a non-symmetric key type before ever reaching the HSM's
    /// real MAC call, enforced by `resolve_algorithm` returning an `Err`.
    #[tokio::test]
    async fn test_mac_rejects_non_symmetric_key_type() -> InterfaceResult<()> {
        let mut mock = MockHsm::new();
        mock.expect_mac_with_metadata()
            .returning(|_slot_id, _key_id, resolve_algorithm, _data| {
                let metadata = MacKeyMetadata {
                    key_type: KeyType::RsaPrivateKey,
                };
                resolve_algorithm(&metadata)?;
                Ok(vec![])
            });
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");

        let result = store.mac("hsm::0::key1", b"data", None).await;

        if !matches!(result, Err(InterfaceError::InvalidRequest(_))) {
            return Err(InterfaceError::Default(format!(
                "expected an InvalidRequest error for a non-symmetric key type, got: {result:?}"
            )));
        }
        Ok(())
    }

    /// `CryptoOracle::mac_verify` must delegate to `HSM::verify_mac_with_metadata` for a
    /// symmetric key (issue #1215).
    #[tokio::test]
    async fn test_mac_verify_delegates_to_hsm_verify_mac_with_metadata() -> InterfaceResult<()> {
        let mut mock = MockHsm::new();
        mock.expect_verify_mac_with_metadata().returning(
            |_slot_id, _key_id, resolve_algorithm, _data, _mac_data| {
                let metadata = MacKeyMetadata {
                    key_type: KeyType::AesKey,
                };
                resolve_algorithm(&metadata)?;
                Ok(true)
            },
        );
        let store = HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm");
        let parameters = CryptographicParameters {
            hashing_algorithm: Some(HashingAlgorithm::SHA256),
            ..CryptographicParameters::default()
        };

        let valid = store
            .mac_verify("hsm::0::key1", b"data", b"mac", Some(&parameters))
            .await?;

        if !valid {
            return Err(InterfaceError::Default(
                "expected mac_verify to report a valid MAC".to_owned(),
            ));
        }
        Ok(())
    }

    #[test]
    fn sensitive_rsa_stubs_have_key_pair_object_types() {
        for (key_type, expected) in [
            (KeyType::RsaPrivateKey, ObjectType::PrivateKey),
            (KeyType::RsaPublicKey, ObjectType::PublicKey),
        ] {
            let meta = KeyMetadata {
                rotation_schedule: None,
                key_type,
                key_length_in_bits: 2048,
                sensitive: true,
                id: "rsa".to_owned(),
                label: String::new(),
                tags: HashSet::new(),
                curve: None,
                start_date: None,
                end_date: None,
                rotate_name: None,
                rotate_generation: None,
                usage: None,
                hss: None,
            };
            assert_eq!(build_sensitive_stub_object(&meta).object_type(), expected);
        }
    }
}

#[cfg(test)]
mod characterization_tests {
    //! Characterization tests pinning the behavior of `build_find_attributes`,
    //! `build_keyset_attributes` and the `find` / `find_by_rotate_name` HSM store paths.

    use std::{collections::HashSet, sync::Arc};

    use cosmian_kmip::kmip_2_1::{
        kmip_attributes::Attributes,
        kmip_objects::ObjectType,
        kmip_types::{
            CryptographicAlgorithm, KeyFormatType, RecommendedCurve, RotateName, RotateNameType,
        },
    };

    use super::{HsmStore, build_find_attributes, build_keyset_attributes, tests::MockHsm};
    use crate::{EcCurve, HsmObjectFilter, KeyMetadata, KeyType, ObjectsStore, UserId};

    fn metadata(key_type: KeyType, bits: usize, curve: Option<EcCurve>) -> KeyMetadata {
        KeyMetadata {
            rotation_schedule: None,
            key_type,
            key_length_in_bits: bits,
            sensitive: false,
            id: "id".to_owned(),
            label: String::new(),
            tags: HashSet::new(),
            curve,
            start_date: None,
            end_date: None,
            rotate_name: None,
            rotate_generation: None,
            usage: None,
            hss: None,
        }
    }

    /// Single call site of `build_find_attributes` (its filter parameter shape is the only thing a
    /// refactor may change).
    fn find_attrs(meta: &Option<KeyMetadata>, filter: HsmObjectFilter) -> Attributes {
        build_find_attributes(meta, filter)
    }

    fn recommended_curve(attrs: &Attributes) -> Option<RecommendedCurve> {
        attrs
            .cryptographic_domain_parameters
            .as_ref()
            .and_then(|p| p.recommended_curve)
    }

    #[test]
    fn characterization_build_find_attributes_meta_aes() {
        let attrs = find_attrs(
            &Some(metadata(KeyType::AesKey, 256, None)),
            HsmObjectFilter::Any,
        );
        assert_eq!(attrs.cryptographic_length, Some(256));
        assert_eq!(
            attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::AES)
        );
        assert_eq!(attrs.object_type, Some(ObjectType::SymmetricKey));
        assert_eq!(attrs.key_format_type, Some(KeyFormatType::Raw));
        assert!(attrs.cryptographic_domain_parameters.is_none());
        assert!(attrs.rotate_name.is_none());
        assert!(attrs.rotate_generation.is_none());
    }

    #[test]
    fn characterization_build_find_attributes_meta_ignores_filter() {
        let attrs = find_attrs(
            &Some(metadata(KeyType::AesKey, 128, None)),
            HsmObjectFilter::EcPublicKey,
        );
        assert_eq!(attrs.cryptographic_length, Some(128));
        assert_eq!(
            attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::AES)
        );
        assert_eq!(attrs.object_type, Some(ObjectType::SymmetricKey));
        assert_eq!(attrs.key_format_type, Some(KeyFormatType::Raw));
    }

    #[test]
    fn characterization_build_find_attributes_meta_rsa_private() {
        let attrs = find_attrs(
            &Some(metadata(KeyType::RsaPrivateKey, 2048, None)),
            HsmObjectFilter::Any,
        );
        assert_eq!(attrs.cryptographic_length, Some(2048));
        assert_eq!(
            attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::RSA)
        );
        assert_eq!(attrs.object_type, Some(ObjectType::PrivateKey));
        assert_eq!(attrs.key_format_type, Some(KeyFormatType::PKCS1));
        assert!(attrs.cryptographic_domain_parameters.is_none());
    }

    #[test]
    fn characterization_build_find_attributes_meta_rsa_public() {
        let attrs = find_attrs(
            &Some(metadata(KeyType::RsaPublicKey, 4096, None)),
            HsmObjectFilter::Any,
        );
        assert_eq!(attrs.cryptographic_length, Some(4096));
        assert_eq!(
            attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::RSA)
        );
        assert_eq!(attrs.object_type, Some(ObjectType::PublicKey));
        assert_eq!(attrs.key_format_type, Some(KeyFormatType::PKCS1));
        assert!(attrs.cryptographic_domain_parameters.is_none());
    }

    #[test]
    fn characterization_build_find_attributes_meta_ec_private_with_curve() {
        let attrs = find_attrs(
            &Some(metadata(KeyType::EcPrivateKey, 256, Some(EcCurve::P256))),
            HsmObjectFilter::Any,
        );
        assert_eq!(attrs.cryptographic_length, Some(256));
        assert_eq!(
            attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::EC)
        );
        assert_eq!(attrs.object_type, Some(ObjectType::PrivateKey));
        assert_eq!(
            attrs.key_format_type,
            Some(KeyFormatType::TransparentECPrivateKey)
        );
        assert_eq!(recommended_curve(&attrs), Some(RecommendedCurve::P256));
        assert!(
            attrs
                .cryptographic_domain_parameters
                .as_ref()
                .unwrap()
                .qlength
                .is_none()
        );
    }

    #[test]
    fn characterization_build_find_attributes_meta_ec_public_with_curve() {
        let attrs = find_attrs(
            &Some(metadata(KeyType::EcPublicKey, 384, Some(EcCurve::P384))),
            HsmObjectFilter::Any,
        );
        assert_eq!(attrs.cryptographic_length, Some(384));
        assert_eq!(
            attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::EC)
        );
        assert_eq!(attrs.object_type, Some(ObjectType::PublicKey));
        assert_eq!(
            attrs.key_format_type,
            Some(KeyFormatType::TransparentECPublicKey)
        );
        assert_eq!(recommended_curve(&attrs), Some(RecommendedCurve::P384));
    }

    #[test]
    fn characterization_build_find_attributes_meta_ec_without_curve() {
        let private = find_attrs(
            &Some(metadata(KeyType::EcPrivateKey, 521, None)),
            HsmObjectFilter::Any,
        );
        assert_eq!(
            private.cryptographic_algorithm,
            Some(CryptographicAlgorithm::EC)
        );
        assert_eq!(private.object_type, Some(ObjectType::PrivateKey));
        assert_eq!(
            private.key_format_type,
            Some(KeyFormatType::TransparentECPrivateKey)
        );
        assert!(private.cryptographic_domain_parameters.is_none());

        let public = find_attrs(
            &Some(metadata(KeyType::EcPublicKey, 521, None)),
            HsmObjectFilter::Any,
        );
        assert_eq!(
            public.cryptographic_algorithm,
            Some(CryptographicAlgorithm::EC)
        );
        assert_eq!(public.object_type, Some(ObjectType::PublicKey));
        assert_eq!(
            public.key_format_type,
            Some(KeyFormatType::TransparentECPublicKey)
        );
        assert!(public.cryptographic_domain_parameters.is_none());
    }

    #[test]
    fn characterization_build_find_attributes_meta_huge_length_defaults_to_zero() {
        let attrs = find_attrs(
            &Some(metadata(KeyType::AesKey, usize::MAX, None)),
            HsmObjectFilter::Any,
        );
        assert_eq!(attrs.cryptographic_length, Some(0));
    }

    #[test]
    fn characterization_build_find_attributes_no_meta_any() {
        let attrs = find_attrs(&None, HsmObjectFilter::Any);
        assert!(attrs.cryptographic_length.is_none());
        assert!(attrs.cryptographic_algorithm.is_none());
        assert!(attrs.object_type.is_none());
        assert!(attrs.key_format_type.is_none());
        assert!(attrs.cryptographic_domain_parameters.is_none());
    }

    #[test]
    fn characterization_build_find_attributes_no_meta_aes() {
        let attrs = find_attrs(&None, HsmObjectFilter::AesKey);
        assert!(attrs.cryptographic_length.is_none());
        assert_eq!(
            attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::AES)
        );
        assert_eq!(attrs.object_type, Some(ObjectType::SymmetricKey));
        assert_eq!(attrs.key_format_type, Some(KeyFormatType::Raw));
    }

    #[test]
    fn characterization_build_find_attributes_no_meta_rsa_variants() {
        let rsa = find_attrs(&None, HsmObjectFilter::RsaKey);
        assert_eq!(
            rsa.cryptographic_algorithm,
            Some(CryptographicAlgorithm::RSA)
        );
        assert!(rsa.object_type.is_none());
        assert!(rsa.key_format_type.is_none());

        let private = find_attrs(&None, HsmObjectFilter::RsaPrivateKey);
        assert_eq!(
            private.cryptographic_algorithm,
            Some(CryptographicAlgorithm::RSA)
        );
        assert_eq!(private.object_type, Some(ObjectType::PrivateKey));
        assert_eq!(private.key_format_type, Some(KeyFormatType::PKCS1));

        let public = find_attrs(&None, HsmObjectFilter::RsaPublicKey);
        assert_eq!(
            public.cryptographic_algorithm,
            Some(CryptographicAlgorithm::RSA)
        );
        assert_eq!(public.object_type, Some(ObjectType::PublicKey));
        assert_eq!(public.key_format_type, Some(KeyFormatType::PKCS1));
    }

    #[test]
    fn characterization_build_find_attributes_no_meta_ec_variants() {
        let ec = find_attrs(&None, HsmObjectFilter::EcKey);
        assert_eq!(ec.cryptographic_algorithm, Some(CryptographicAlgorithm::EC));
        assert!(ec.object_type.is_none());
        assert!(ec.key_format_type.is_none());

        let private = find_attrs(&None, HsmObjectFilter::EcPrivateKey);
        assert_eq!(
            private.cryptographic_algorithm,
            Some(CryptographicAlgorithm::EC)
        );
        assert_eq!(private.object_type, Some(ObjectType::PrivateKey));
        assert_eq!(
            private.key_format_type,
            Some(KeyFormatType::TransparentECPrivateKey)
        );

        let public = find_attrs(&None, HsmObjectFilter::EcPublicKey);
        assert_eq!(
            public.cryptographic_algorithm,
            Some(CryptographicAlgorithm::EC)
        );
        assert_eq!(public.object_type, Some(ObjectType::PublicKey));
        assert_eq!(
            public.key_format_type,
            Some(KeyFormatType::TransparentECPublicKey)
        );
    }

    #[test]
    fn characterization_build_find_attributes_meta_eddsa_curves() {
        let ed = find_attrs(
            &Some(metadata(KeyType::EcPrivateKey, 256, Some(EcCurve::Ed25519))),
            HsmObjectFilter::Any,
        );
        assert_eq!(
            ed.cryptographic_algorithm,
            Some(CryptographicAlgorithm::Ed25519)
        );
        assert_eq!(recommended_curve(&ed), Some(RecommendedCurve::CURVEED25519));
    }

    #[cfg(feature = "non-fips")]
    #[test]
    fn characterization_build_find_attributes_meta_non_fips_curves() {
        let x = find_attrs(
            &Some(metadata(KeyType::EcPublicKey, 256, Some(EcCurve::X25519))),
            HsmObjectFilter::Any,
        );
        assert_eq!(
            x.cryptographic_algorithm,
            Some(CryptographicAlgorithm::ECDH)
        );
        assert_eq!(recommended_curve(&x), Some(RecommendedCurve::CURVE25519));

        let k1 = find_attrs(
            &Some(metadata(
                KeyType::EcPrivateKey,
                256,
                Some(EcCurve::Secp256k1),
            )),
            HsmObjectFilter::Any,
        );
        assert_eq!(k1.cryptographic_algorithm, Some(CryptographicAlgorithm::EC));
        assert_eq!(recommended_curve(&k1), Some(RecommendedCurve::SECP256K1));
    }

    #[test]
    fn characterization_build_keyset_attributes_copies_rotation_fields() {
        let mut meta = metadata(KeyType::AesKey, 256, None);
        meta.rotate_name = Some("my-keyset".to_owned());
        meta.rotate_generation = Some(7);
        let attrs = build_keyset_attributes(&meta);
        assert_eq!(
            attrs.rotate_name.as_ref().and_then(RotateName::value),
            Some("my-keyset")
        );
        assert_eq!(attrs.rotate_generation, Some(7));
        assert_eq!(attrs.cryptographic_length, Some(256));
        assert_eq!(
            attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::AES)
        );
        assert_eq!(attrs.object_type, Some(ObjectType::SymmetricKey));
        assert_eq!(attrs.key_format_type, Some(KeyFormatType::Raw));
    }

    #[test]
    fn characterization_build_keyset_attributes_without_rotation_fields() {
        let attrs = build_keyset_attributes(&metadata(KeyType::RsaPublicKey, 2048, None));
        assert!(attrs.rotate_name.is_none());
        assert!(attrs.rotate_generation.is_none());
        assert_eq!(
            attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::RSA)
        );
        assert_eq!(attrs.object_type, Some(ObjectType::PublicKey));
    }

    fn store(mock: MockHsm) -> HsmStore {
        HsmStore::new(Arc::new(mock), &["admin".to_owned()], "cosmian", "hsm")
    }

    #[tokio::test]
    async fn characterization_find_passes_same_filter_to_every_slot() {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .return_once(|| Ok(vec![1, 2]));
        mock.expect_find()
            .withf(|_, filter| matches!(filter, HsmObjectFilter::AesKey))
            .times(2)
            .returning(|slot, _| Ok(vec![format!("key{slot}").into_bytes()]));
        mock.expect_get_key_metadata().returning(|_, _| Ok(None));
        let attrs = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            ..Attributes::default()
        };
        let found = store(mock)
            .find(Some(&attrs), None, &UserId::from("admin"), false, "cosmian")
            .await
            .unwrap();
        assert_eq!(found.len(), 2);
        let (uid1, state1, attrs1) = found.first().unwrap();
        assert_eq!(uid1, "hsm::1::key1");
        assert_eq!(*state1, cosmian_kmip::kmip_0::kmip_types::State::Active);
        assert_eq!(
            attrs1.cryptographic_algorithm,
            Some(CryptographicAlgorithm::AES)
        );
        assert_eq!(attrs1.object_type, Some(ObjectType::SymmetricKey));
        assert_eq!(attrs1.key_format_type, Some(KeyFormatType::Raw));
        assert!(attrs1.cryptographic_length.is_none());
        let (uid2, _, attrs2) = &found[1];
        assert_eq!(uid2, "hsm::2::key2");
        assert_eq!(
            attrs2.cryptographic_algorithm,
            Some(CryptographicAlgorithm::AES)
        );
    }

    #[tokio::test]
    async fn characterization_find_ec_private_filter_without_metadata() {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .return_once(|| Ok(vec![9]));
        mock.expect_find()
            .withf(|slot, filter| *slot == 9 && matches!(filter, HsmObjectFilter::EcPrivateKey))
            .times(1)
            .returning(|_, _| Ok(vec![b"ec".to_vec()]));
        mock.expect_get_key_metadata().returning(|_, _| Ok(None));
        let attrs = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::ECDSA),
            object_type: Some(ObjectType::PrivateKey),
            ..Attributes::default()
        };
        let found = store(mock)
            .find(Some(&attrs), None, &UserId::from("admin"), false, "cosmian")
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        let (uid, _, out) = found.first().unwrap();
        assert_eq!(uid, "hsm::9::ec");
        assert_eq!(
            out.cryptographic_algorithm,
            Some(CryptographicAlgorithm::EC)
        );
        assert_eq!(out.object_type, Some(ObjectType::PrivateKey));
        assert_eq!(
            out.key_format_type,
            Some(KeyFormatType::TransparentECPrivateKey)
        );
    }

    #[tokio::test]
    async fn characterization_find_attributes_from_metadata() {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .return_once(|| Ok(vec![3]));
        mock.expect_find()
            .withf(|_, filter| matches!(filter, HsmObjectFilter::Any))
            .times(1)
            .returning(|_, _| Ok(vec![b"rsa".to_vec()]));
        mock.expect_get_key_metadata()
            .returning(|_, _| Ok(Some(metadata(KeyType::RsaPublicKey, 2048, None))));
        let found = store(mock)
            .find(None, None, &UserId::from("admin"), false, "cosmian")
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        let (uid, _, out) = found.first().unwrap();
        assert_eq!(uid, "hsm::3::rsa");
        assert_eq!(out.cryptographic_length, Some(2048));
        assert_eq!(
            out.cryptographic_algorithm,
            Some(CryptographicAlgorithm::RSA)
        );
        assert_eq!(out.object_type, Some(ObjectType::PublicKey));
        assert_eq!(out.key_format_type, Some(KeyFormatType::PKCS1));
    }

    #[tokio::test]
    async fn characterization_find_incompatible_filter_skips_hsm() {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .return_once(|| Ok(vec![3]));
        mock.expect_find().never();
        let attrs = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            object_type: Some(ObjectType::PrivateKey),
            ..Attributes::default()
        };
        let found = store(mock)
            .find(Some(&attrs), None, &UserId::from("admin"), false, "cosmian")
            .await
            .unwrap();
        assert_eq!(found.len(), 0);
    }

    /// KMIP 2.1 §6.1.28: an HSM key cannot carry the attributes it keeps no metadata for, so a
    /// filter on one of them excludes every HSM key instead of being ignored (#1680). The
    /// attributes it does evaluate (type, algorithm, length, tags) still find the key.
    #[tokio::test]
    async fn find_excludes_hsm_keys_on_attributes_they_cannot_carry() {
        let find = |attrs: Attributes| async move {
            let mut mock = MockHsm::new();
            mock.expect_get_available_slot_list()
                .returning(|| Ok(vec![1]));
            mock.expect_find()
                .returning(|_, _| Ok(vec![b"aes".to_vec()]));
            mock.expect_get_key_metadata()
                .returning(|_, _| Ok(Some(metadata(KeyType::AesKey, 256, None))));
            store(mock)
                .find(Some(&attrs), None, &UserId::from("admin"), false, "cosmian")
                .await
                .unwrap()
                .len()
        };
        let none = Attributes::default;
        for (attribute, filter) in [
            (
                "Extractable",
                Attributes {
                    extractable: Some(false),
                    ..none()
                },
            ),
            (
                "InitialDate",
                Attributes {
                    initial_date: Some(time::OffsetDateTime::UNIX_EPOCH),
                    ..none()
                },
            ),
            (
                "ProtectionPeriod",
                Attributes {
                    protection_period: Some(60),
                    ..none()
                },
            ),
            (
                "QuantumSafe",
                Attributes {
                    quantum_safe: Some(true),
                    ..none()
                },
            ),
            (
                "Critical",
                Attributes {
                    critical: Some(false),
                    ..none()
                },
            ),
        ] {
            assert_eq!(
                find(filter).await,
                0,
                "Locate by {attribute} found an HSM key"
            );
        }
        let evaluated = Attributes {
            object_type: Some(ObjectType::SymmetricKey),
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            ..none()
        };
        assert_eq!(find(evaluated).await, 1);
    }

    /// The attributes an HSM key reports from its metadata (Sensitive, usage mask, Key Format
    /// Type, validity dates, rotation schedule and generation, the `hsm-label` Vendor Attribute)
    /// are evaluated, not used to exclude every HSM key (KMIP 2.1 §6.1.28, #1680).
    #[tokio::test]
    async fn find_evaluates_the_attributes_hsm_metadata_carries() {
        use cosmian_kmip::{
            kmip_0::kmip_types::CryptographicUsageMask,
            kmip_2_1::{extra::VENDOR_ATTR_HSM_LABEL, kmip_types::VendorAttributeValue},
        };

        use crate::crypto_oracle::{KeyUsageFlags, RotationSchedule};

        let activation = time::macros::datetime!(2030-01-01 0:00 UTC);
        let deactivation = time::macros::datetime!(2031-01-01 0:00 UTC);
        let interval = 30 * crate::SECS_PER_DAY;
        let find = |attrs: Attributes| async move {
            let mut mock = MockHsm::new();
            mock.expect_get_available_slot_list()
                .returning(|| Ok(vec![1]));
            mock.expect_find()
                .returning(|_, _| Ok(vec![b"aes".to_vec()]));
            mock.expect_get_key_metadata().returning(move |_, _| {
                let mut meta = metadata(KeyType::AesKey, 256, None);
                meta.sensitive = true;
                meta.label = "payments".to_owned();
                meta.start_date = Some(activation.date());
                meta.end_date = Some(deactivation.date());
                meta.rotation_schedule = Some(RotationSchedule {
                    interval_days: 30,
                    anchor: Some(activation.date()),
                    legacy_end_date: false,
                });
                meta.rotate_generation = Some(2);
                meta.usage = Some(KeyUsageFlags::ENCRYPT | KeyUsageFlags::DECRYPT);
                Ok(Some(meta))
            });
            store(mock)
                .find(Some(&attrs), None, &UserId::from("admin"), false, "cosmian")
                .await
                .unwrap()
                .len()
        };
        let none = Attributes::default;
        let label = |value: &str| {
            let mut attrs = none();
            attrs.set_vendor_attribute(
                "cosmian",
                VENDOR_ATTR_HSM_LABEL,
                VendorAttributeValue::TextString(value.to_owned()),
            );
            attrs
        };
        for (expected, attribute, filter) in vec![
            (
                1,
                "Sensitive = true",
                Attributes {
                    sensitive: Some(true),
                    ..none()
                },
            ),
            (
                0,
                "Sensitive = false",
                Attributes {
                    sensitive: Some(false),
                    ..none()
                },
            ),
            (
                1,
                "usage Encrypt",
                Attributes {
                    cryptographic_usage_mask: Some(CryptographicUsageMask::Encrypt),
                    ..none()
                },
            ),
            (
                0,
                "usage Encrypt | WrapKey",
                Attributes {
                    cryptographic_usage_mask: Some(
                        CryptographicUsageMask::Encrypt | CryptographicUsageMask::WrapKey,
                    ),
                    ..none()
                },
            ),
            (
                1,
                "KeyFormatType Raw",
                Attributes {
                    key_format_type: Some(KeyFormatType::Raw),
                    ..none()
                },
            ),
            (
                0,
                "KeyFormatType PKCS1",
                Attributes {
                    key_format_type: Some(KeyFormatType::PKCS1),
                    ..none()
                },
            ),
            (
                1,
                "its ActivationDate",
                Attributes {
                    activation_date: Some(activation),
                    ..none()
                },
            ),
            (
                0,
                "another ActivationDate",
                Attributes {
                    activation_date: Some(activation + time::Duration::DAY),
                    ..none()
                },
            ),
            (
                1,
                "its DeactivationDate",
                Attributes {
                    deactivation_date: Some(deactivation),
                    ..none()
                },
            ),
            (
                0,
                "another DeactivationDate",
                Attributes {
                    deactivation_date: Some(deactivation + time::Duration::DAY),
                    ..none()
                },
            ),
            (
                1,
                "its rotate date",
                Attributes {
                    rotate_date: Some(activation),
                    ..none()
                },
            ),
            (
                0,
                "another rotate date",
                Attributes {
                    rotate_date: Some(deactivation),
                    ..none()
                },
            ),
            (
                1,
                "its rotate interval",
                Attributes {
                    rotate_interval: Some(interval),
                    ..none()
                },
            ),
            (
                0,
                "another rotate interval",
                Attributes {
                    rotate_interval: Some(interval + crate::SECS_PER_DAY),
                    ..none()
                },
            ),
            (
                1,
                "its rotate generation",
                Attributes {
                    rotate_generation: Some(2),
                    ..none()
                },
            ),
            (
                0,
                "another rotate generation",
                Attributes {
                    rotate_generation: Some(3),
                    ..none()
                },
            ),
            (1, "its hsm-label", label("payments")),
            (0, "another hsm-label", label("billing")),
        ] {
            assert_eq!(find(filter).await, expected, "Locate by {attribute}");
        }
    }

    #[tokio::test]
    async fn characterization_find_by_rotate_name_scans_all_slots_and_filters() {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .return_once(|| Ok(vec![4]));
        mock.expect_find()
            .withf(|slot, filter| *slot == 4 && matches!(filter, HsmObjectFilter::Any))
            .times(1)
            .returning(|_, _| Ok(vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]));
        mock.expect_get_key_metadata().returning(|_, id| {
            let mut meta = metadata(KeyType::AesKey, 256, None);
            match id {
                b"a" => {
                    meta.rotate_name = Some("rot".to_owned());
                    meta.rotate_generation = Some(2);
                }
                b"b" => {
                    meta.rotate_name = Some("other".to_owned());
                    meta.rotate_generation = Some(2);
                }
                _ => {}
            }
            Ok(Some(meta))
        });
        let results = store(mock)
            .find_by_rotate_name("rot", None, &UserId::from("admin"))
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        let (uid, attrs) = results.first().unwrap();
        assert_eq!(uid, "hsm::4::a");
        assert_eq!(
            attrs.rotate_name.as_ref().and_then(RotateName::value),
            Some("rot")
        );
        assert_eq!(attrs.rotate_generation, Some(2));
        assert_eq!(attrs.cryptographic_length, Some(256));
        assert_eq!(
            attrs.cryptographic_algorithm,
            Some(CryptographicAlgorithm::AES)
        );
        assert_eq!(attrs.object_type, Some(ObjectType::SymmetricKey));
        assert_eq!(attrs.key_format_type, Some(KeyFormatType::Raw));
    }

    #[tokio::test]
    async fn characterization_find_by_rotate_name_generation_filter() {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .returning(|| Ok(vec![4]));
        mock.expect_find()
            .returning(|_, _| Ok(vec![b"a".to_vec(), b"b".to_vec()]));
        mock.expect_get_key_metadata().returning(|_, id| {
            let mut meta = metadata(KeyType::AesKey, 256, None);
            meta.rotate_name = Some("rot".to_owned());
            meta.rotate_generation = Some(if id == b"a" { 1 } else { 2 });
            Ok(Some(meta))
        });
        let store = store(mock);
        let user = UserId::from("admin");
        let gen2 = store
            .find_by_rotate_name("rot", Some(2), &user)
            .await
            .unwrap();
        assert_eq!(gen2.len(), 1);
        assert_eq!(gen2.first().unwrap().0, "hsm::4::b");
        let gen3 = store
            .find_by_rotate_name("rot", Some(3), &user)
            .await
            .unwrap();
        assert_eq!(gen3.len(), 0);
        let all = store.find_by_rotate_name("rot", None, &user).await.unwrap();
        assert_eq!(all.len(), 2);
    }

    #[tokio::test]
    async fn characterization_find_by_rotate_name_uid_form_targets_single_slot() {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list().never();
        mock.expect_find()
            .withf(|slot, _| *slot == 5)
            .times(1)
            .returning(|_, _| Ok(vec![b"x".to_vec()]));
        mock.expect_get_key_metadata().returning(|_, _| {
            let mut meta = metadata(KeyType::AesKey, 128, None);
            meta.rotate_name = Some("hsm::5::keyset".to_owned());
            meta.rotate_generation = Some(1);
            Ok(Some(meta))
        });
        let results = store(mock)
            .find_by_rotate_name("hsm::5::keyset", None, &UserId::from("admin"))
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        let (uid, attrs) = results.first().unwrap();
        assert_eq!(uid, "hsm::5::x");
        assert_eq!(
            attrs.rotate_name.as_ref().and_then(RotateName::value),
            Some("hsm::5::keyset")
        );
        assert_eq!(attrs.rotate_generation, Some(1));
        assert_eq!(attrs.cryptographic_length, Some(128));
    }

    #[tokio::test]
    async fn find_due_for_rotation_returns_admin_owner_and_keyset_head_only() {
        let now = time::OffsetDateTime::now_utc();
        let yesterday = now.date() - time::Duration::days(1);
        let tomorrow = now.date() + time::Duration::days(1);
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .returning(|| Ok(vec![0]));
        mock.expect_find().returning(|_, _| {
            Ok([b"a", b"b", b"c", b"d", b"e", b"f", b"g"]
                .into_iter()
                .map(|id| id.to_vec())
                .collect())
        });
        mock.expect_get_key_metadata().returning(move |_, id| {
            let mut meta = metadata(KeyType::AesKey, 256, None);
            meta.start_date = Some(yesterday - time::Duration::days(30));
            meta.end_date = Some(if id == b"d" { tomorrow } else { yesterday });
            if id != b"g" {
                meta.rotate_name = Some("c".to_owned());
                meta.rotate_generation = Some(0);
            }
            if id == b"a" || id == b"b" {
                meta.rotate_name = Some("n".to_owned());
                meta.rotate_generation = Some(i32::from(id != b"a"));
            }
            // e: lone CKA_END_DATE (not armed by the KMS); f: empty schedule
            if id == b"e" {
                meta.start_date = None;
            }
            if id == b"f" {
                meta.start_date = meta.end_date;
            }
            Ok(Some(meta))
        });
        let due: HashSet<(String, String)> = store(mock)
            .find_due_for_rotation(now)
            .await
            .unwrap()
            .into_iter()
            .collect();
        let expected: HashSet<(String, String)> = [
            ("hsm::0::b".to_owned(), "admin".to_owned()),
            ("hsm::0::c".to_owned(), "admin".to_owned()),
        ]
        .into_iter()
        .collect();
        assert_eq!(due, expected);
    }

    #[tokio::test]
    async fn find_filters_by_rotate_name() {
        let mut mock = MockHsm::new();
        mock.expect_get_available_slot_list()
            .returning(|| Ok(vec![0]));
        mock.expect_find()
            .returning(|_, _| Ok(vec![b"k1".to_vec(), b"k2".to_vec(), b"k3".to_vec()]));
        mock.expect_get_key_metadata().returning(|_, id| {
            let mut meta = metadata(KeyType::AesKey, 256, None);
            if id == b"k1" {
                meta.rotate_name = Some("hsm::0::k1".to_owned());
            } else if id == b"k2" {
                meta.rotate_name = Some("hsm::0::k2".to_owned());
            }
            Ok(Some(meta))
        });

        let search = Attributes {
            rotate_name: Some(RotateName::text("hsm::0::k1")),
            ..Attributes::default()
        };
        let hsm_store = store(mock);
        let found = hsm_store
            .find_all(Some(&search), None, "cosmian")
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "hsm::0::k1");

        // A type-only filter (KMIP 2.1 §6.1.28) matches every key that has a rotate name.
        let type_only = Attributes {
            rotate_name: Some(RotateName::type_only(
                RotateNameType::UninterpretedTextString,
            )),
            ..Attributes::default()
        };
        let found = hsm_store
            .find_all(Some(&type_only), None, "cosmian")
            .await
            .unwrap();
        let mut uids: Vec<_> = found.iter().map(|(uid, ..)| uid.as_str()).collect();
        uids.sort_unstable();
        assert_eq!(uids, ["hsm::0::k1", "hsm::0::k2"]);
    }

    #[test]
    fn validity_day_rounding_and_state() {
        use cosmian_kmip::kmip_0::kmip_types::State;
        use time::macros::{date, datetime};

        use super::{
            HSM_ACTIVATION_CLOCK_SKEW, activation_day, deactivation_day, state_from_validity,
        };
        let now = datetime!(2030-01-01 12:00 UTC);
        // Within the skew: "now". Exact midnight in the future: kept. Otherwise rounds up.
        assert_eq!(
            activation_day(now + HSM_ACTIVATION_CLOCK_SKEW, now),
            date!(2030 - 01 - 01)
        );
        assert_eq!(
            activation_day(datetime!(2030-01-03 00:00 UTC), now),
            date!(2030 - 01 - 03)
        );
        assert_eq!(
            activation_day(datetime!(2030-01-03 00:00:01 UTC), now),
            date!(2030 - 01 - 04)
        );
        assert_eq!(
            activation_day(datetime!(2020-01-01 10:00 UTC), now),
            date!(2020 - 01 - 01)
        );
        // Deactivation truncates.
        assert_eq!(
            deactivation_day(datetime!(2030-01-03 23:59 UTC)),
            date!(2030 - 01 - 03)
        );
        let today = date!(2030 - 01 - 01);
        assert_eq!(state_from_validity(None, None, today), State::Active);
        assert_eq!(
            state_from_validity(Some(date!(2030 - 01 - 02)), None, today),
            State::PreActive
        );
        assert_eq!(
            state_from_validity(None, Some(today), today),
            State::Deactivated
        );
        // Same-day window with a mid-day activation inverts: Deactivated, documented limit.
        assert_eq!(
            state_from_validity(Some(date!(2030 - 01 - 02)), Some(today), today),
            State::Deactivated
        );
    }
}
