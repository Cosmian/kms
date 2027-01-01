//! Runtime cryptographic inventory: the keys and certificates held by the KMS as a
//! `CycloneDX` 1.6 CBOM, with a quantum-vulnerability verdict per asset (see [`classify`]).
//!
//! The export only reads attributes (and, for certificates, the public DER): no key material is
//! ever loaded into the document. Visibility is the one of `Locate`: a caller sees the objects
//! it owns or was granted, an active Crypto Officer sees all of them, and when a Crypto Officer
//! role is configured the inventory is restricted to it.

pub(crate) mod classify;

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
};

use cosmian_kms_server_database::reexport::{
    cosmian_kmip::{
        kmip_0::kmip_types::State,
        kmip_2_1::{
            KmipOperation,
            kmip_attributes::Attributes,
            kmip_objects::{Object, ObjectType},
        },
    },
    cosmian_kms_interfaces::{DestroyedFilter, FindOptions},
};
use futures::{StreamExt, TryStreamExt, stream};
use openssl::{
    asn1::{Asn1Time, Asn1TimeRef},
    nid::Nid,
    x509::{X509, X509NameRef},
};
use serde_json::{Map, Value, json};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
use tracing::warn;

use self::classify::{
    AlgorithmClass, QuantumSafety, classify_key, classify_public_key, classify_signature_algorithm,
};
use crate::{
    core::{
        KMS,
        operations::{hsm_admin_prefixes, hsm_visibility},
        retrieve_object_utils::lifecycle_transition,
        uid_utils::ObjectHandle,
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
};

/// Largest page of assets: bounds the work and the size of one response.
pub(crate) const MAX_CBOM_PAGE: usize = 1000;

/// Largest accepted offset: the stores fetch `offset + limit` rows per query (same bound as
/// `Locate`).
const MAX_CBOM_OFFSET: usize = 1_000_000;

/// Filters and page of one CBOM export.
#[derive(Debug)]
pub(crate) struct CbomQuery {
    /// Only objects owned by this user (the caller, unless it is a Crypto Officer).
    pub owner: Option<String>,
    /// Only objects carrying all these tags.
    pub tags: Vec<String>,
    /// Only objects in this exact state; destroyed objects are otherwise omitted.
    pub state: Option<State>,
    pub offset: usize,
    pub limit: usize,
}

/// An HSM key is visible to an administrator of its own instance, otherwise only when granted:
/// HSMs record no per-user permissions.
fn hsm_key_visible(handle: ObjectHandle<'_>, options: &FindOptions) -> bool {
    handle
        .hsm_prefix()
        .is_some_and(|prefix| options.hsm_admin_prefixes.contains(prefix))
        || options
            .hsm_granted_uids
            .as_ref()
            .is_none_or(|granted| granted.contains(handle.as_str()))
}

/// The objects of other owners whose metadata `user` may read: an asset exposes what
/// `GetAttributes` returns, so it needs the grant `GetAttributes` needs (`Get` or
/// `GetAttributes`, possibly granted to everyone).
async fn readable_grants(kms: &KMS, user: &UserId) -> KResult<BTreeSet<String>> {
    Ok(kms
        .database
        .list_user_operations_granted(user)
        .await?
        .into_iter()
        .filter(|(_, (owner, _, ops))| {
            owner != user.as_str()
                && (ops.contains(&KmipOperation::Get)
                    || ops.contains(&KmipOperation::GetAttributes))
        })
        .map(|(uid, _)| uid)
        .collect())
}

/// Per-row database reads a CBOM page runs concurrently (bounded below the DB pool size).
const CBOM_READ_CONCURRENCY: usize = 8;

/// The database objects among `readable` that match the tags and state of `query`.
///
/// shortcut: one lookup per readable grant, since the stores cannot restrict a search to a list
/// of uids (the grant list itself is already loaded whole); upgrade with such a store query.
async fn readable_granted_rows(
    kms: &KMS,
    query: &CbomQuery,
    readable: &BTreeSet<String>,
) -> KResult<Vec<(String, State, Attributes)>> {
    let wanted_tags: HashSet<String> = query.tags.iter().cloned().collect();
    let wanted_tags = &wanted_tags;
    // HSM keys come from the HSM stores (see `hsm_granted_uids`).
    let rows = stream::iter(
        readable
            .iter()
            .filter(|uid| !ObjectHandle::from(uid.as_str()).is_hsm()),
    )
    .map(|uid| async move {
        let Some((state, attributes)) = kms.database.retrieve_state(uid).await? else {
            return KResult::Ok(None);
        };
        let state_matches = query.state.map_or(
            !matches!(state, State::Destroyed | State::Destroyed_Compromised),
            |wanted| state == wanted,
        );
        let kept = state_matches
            && (wanted_tags.is_empty()
                || kms
                    .database
                    .retrieve_tags(uid)
                    .await?
                    .is_superset(wanted_tags));
        Ok(kept.then(|| (uid.clone(), state, attributes)))
    })
    .buffered(CBOM_READ_CONCURRENCY)
    .try_collect::<Vec<_>>()
    .await?;
    Ok(rows.into_iter().flatten().collect())
}

/// Build one page of the CBOM of the objects `user` may see.
///
/// shortcut: pages are cut with `offset` like `Locate` (the stores have no keyset pagination),
/// so a page costs `offset + limit` rows; upgrade when a store exposes a cursor.
///
/// # Errors
/// - [`KmsError::Unauthorized`] when a Crypto Officer role is configured and `user` is not an
///   active Crypto Officer, or when a non-Crypto-Officer filters on another owner
/// - [`KmsError::InvalidRequest`] for an out-of-range `limit` or `offset`
/// - database errors
pub(crate) async fn cbom(kms: &KMS, user: &UserId, query: &CbomQuery) -> KResult<Value> {
    let is_crypto_officer = kms.is_crypto_officer(user).await?;
    if !kms.params.crypto_officer.users.is_empty() && !is_crypto_officer {
        return Err(KmsError::Unauthorized(
            "the cryptographic inventory is restricted to an active Crypto Officer".to_owned(),
        ));
    }
    if query.limit == 0 || query.limit > MAX_CBOM_PAGE {
        return Err(KmsError::InvalidRequest(format!(
            "limit must be between 1 and {MAX_CBOM_PAGE}"
        )));
    }
    if query.offset > MAX_CBOM_OFFSET {
        return Err(KmsError::InvalidRequest(format!(
            "offset exceeds {MAX_CBOM_OFFSET}"
        )));
    }
    if let Some(owner) = &query.owner
        && !is_crypto_officer
        && owner != user.as_str()
    {
        return Err(KmsError::Unauthorized(
            "only a Crypto Officer may export the inventory of another owner".to_owned(),
        ));
    }

    let page_end = query
        .offset
        .checked_add(query.limit)
        .ok_or_else(|| KmsError::InvalidRequest("offset and limit are too large".to_owned()))?;
    let mut search = Attributes::default();
    if !query.tags.is_empty() {
        search.set_tags(kms.vendor_id(), &query.tags)?;
    }
    // An ordinary caller listing every visible object also sees the objects of other owners it
    // may read: select them positively, never by elimination from a page of any-grant rows.
    let readable = if is_crypto_officer || query.owner.is_some() {
        None
    } else {
        Some(readable_grants(kms, user).await?)
    };
    let (hsm_admin_prefixes, hsm_granted_uids) = if let Some(readable) = &readable {
        // one snapshot: a reload in between must not make a partial admin look like a full one
        let instances = &kms.hsm_runtime().instances;
        let prefixes = hsm_admin_prefixes(instances, user);
        // Every instance administered (vacuously so without HSM): no restriction.
        let granted = (prefixes.len() != instances.len()).then(|| {
            Arc::new(
                readable
                    .iter()
                    .filter(|uid| ObjectHandle::from(uid.as_str()).is_hsm())
                    .cloned()
                    .collect(),
            )
        });
        (Arc::new(prefixes), granted)
    } else {
        hsm_visibility(kms, user).await?
    };
    let options = FindOptions {
        // one more row than the page tells whether another page follows
        limit: Some(page_end + 1),
        destroyed: DestroyedFilter::Exclude,
        hsm_granted_uids,
        hsm_admin_prefixes,
        ..FindOptions::default()
    };
    let mut rows = if let Some(owner) = &query.owner {
        kms.database
            .find_with_options(
                Some(&search),
                query.state,
                &UserId::from(owner.as_str()),
                true,
                kms.vendor_id(),
                &options,
            )
            .await?
    } else if is_crypto_officer {
        kms.database
            .find_all_with_options(Some(&search), query.state, kms.vendor_id(), &options)
            .await?
    } else {
        // owned database objects, the visible HSM keys, then the readable grants: independent
        // queries, run concurrently
        let owned = async {
            KResult::Ok(
                kms.database
                    .find_with_options(
                        Some(&search),
                        query.state,
                        user,
                        true,
                        kms.vendor_id(),
                        &options,
                    )
                    .await?,
            )
        };
        // An HSM store answers an ownership query from a non-admin with nothing: ask without
        // ownership, `hsm_granted_uids` and `hsm_admin_prefixes` restrict its keys.
        let hsm = async {
            if kms.hsm_runtime().instances.is_empty() {
                return KResult::Ok(Vec::new());
            }
            Ok(kms
                .database
                .find_in_hsm_stores_with_options(
                    Some(&search),
                    query.state,
                    user,
                    kms.vendor_id(),
                    &options,
                )
                .await?)
        };
        let granted = async {
            match &readable {
                Some(readable) => readable_granted_rows(kms, query, readable).await,
                None => Ok(Vec::new()),
            }
        };
        let (mut rows, hsm_rows, granted_rows) = tokio::try_join!(owned, hsm, granted)?;
        // the HSM keys of the instances `user` administers come from the HSM query
        rows.retain(|(uid, _, _)| !ObjectHandle::from(uid.as_str()).is_hsm());
        rows.extend(hsm_rows);
        rows.extend(granted_rows);
        rows
    };
    rows.retain(|(uid, state, _)| {
        let handle = ObjectHandle::from(uid.as_str());
        query.state.is_none_or(|wanted| *state == wanted)
            // HSM keys record no owner
            && (!handle.is_hsm() || (query.owner.is_none() && hsm_key_visible(handle, &options)))
    });
    // Newest first, like Locate (KMIP 2.1 §6.1.28); the uid breaks ties so pages never overlap.
    rows.sort_by(|a, b| {
        b.2.initial_date
            .cmp(&a.2.initial_date)
            .then_with(|| a.0.cmp(&b.0))
    });
    let more = rows.len() > page_end;

    let mut algorithms: BTreeMap<String, AlgorithmClass> = BTreeMap::new();
    let mut assets = Vec::new();
    let mut counts: BTreeMap<QuantumSafety, usize> = BTreeMap::new();
    // Per-row reads run concurrently, in page order.
    let page = stream::iter(rows.into_iter().skip(query.offset).take(query.limit))
        .map(|(uid, state, mut attributes)| async move {
            let is_hsm = ObjectHandle::from(uid.as_str()).is_hsm();
            // The DB tag index is authoritative: the tag copy in the stored attributes can be
            // stale. HSM keys build their attributes, tags included, from the HSM on every read.
            if !is_hsm {
                attributes.set_tags(kms.vendor_id(), kms.database.retrieve_tags(&uid).await?)?;
            }
            let owm = if attributes.object_type == Some(ObjectType::Certificate) {
                kms.database.retrieve_object(&uid).await?
            } else {
                None
            };
            KResult::Ok((uid, state, attributes, is_hsm, owm))
        })
        .buffered(CBOM_READ_CONCURRENCY)
        .try_collect::<Vec<_>>()
        .await?;
    for (uid, state, attributes, is_hsm, owm) in page {
        // Report the effective state: KMIP 2.1 §4.57 time-based transitions are applied lazily,
        // so the stored state can lag (the `state` filter stays on the stored one). HSM keys
        // derive their state from their dates on every read.
        let state = if is_hsm {
            state
        } else {
            lifecycle_transition(
                state,
                attributes.activation_date,
                attributes.deactivation_date,
            )?
            .unwrap_or(state)
        };
        let mut asset = Asset::new(&uid, state, &attributes);
        if let Some(owm) = &owm
            && let Object::Certificate(certificate) = owm.object()
        {
            asset.certificate = match X509::from_der(&certificate.certificate_value) {
                Ok(x509) => Some(CertificateInfo::new(&x509)),
                Err(e) => {
                    warn!(
                        "CBOM: certificate {uid} is not valid DER, classified from its attributes: {e}"
                    );
                    None
                }
            };
        }
        let component = asset.component(kms.vendor_id(), query.owner.as_deref(), &mut algorithms);
        *counts.entry(asset.safety()).or_default() += 1;
        assets.push(component);
    }

    let algorithm_components = algorithms.values().map(algorithm_component);
    let asset_count = assets.len();
    let components: Vec<Value> = algorithm_components.chain(assets).collect();
    let mut properties = vec![
        prop("cosmian:cbom-offset", &query.offset),
        prop("cosmian:cbom-limit", &query.limit),
        prop("cosmian:cbom-assets", &asset_count),
    ];
    if more {
        properties.push(prop("cosmian:cbom-next-offset", &page_end));
    }
    for safety in QuantumSafety::ALL {
        properties.push(prop(
            &format!("cosmian:cbom-{}", safety.as_str()),
            &counts.get(&safety).copied().unwrap_or_default(),
        ));
    }
    Ok(json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "version": 1,
        "metadata": {
            "timestamp": OffsetDateTime::now_utc().format(&Rfc3339).ok(),
            "component": {
                "type": "application",
                "bom-ref": "cosmian-kms",
                "name": "cosmian-kms",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "tools": { "components": [{
                "type": "application",
                "name": "cosmian-kms",
                "version": env!("CARGO_PKG_VERSION"),
            }]},
            "properties": properties,
        },
        "components": components,
    }))
}

/// A `CycloneDX` name/value property.
fn prop<V: ToString + ?Sized>(name: &str, value: &V) -> Value {
    json!({ "name": name, "value": value.to_string() })
}

fn rfc3339(date: OffsetDateTime) -> Option<String> {
    date.format(&Rfc3339).ok()
}

/// Public facts of an X.509 certificate.
struct CertificateInfo {
    subject: String,
    issuer: String,
    not_before: Option<String>,
    not_after: Option<String>,
    signature: AlgorithmClass,
    key: AlgorithmClass,
}

impl CertificateInfo {
    fn new(x509: &X509) -> Self {
        let signature_algorithm = Nid::from_raw(x509.signature_algorithm().object().nid().as_raw())
            .long_name()
            .unwrap_or("unknown");
        Self {
            subject: distinguished_name(x509.subject_name()),
            issuer: distinguished_name(x509.issuer_name()),
            not_before: asn1_time(x509.not_before()),
            not_after: asn1_time(x509.not_after()),
            signature: classify_signature_algorithm(signature_algorithm),
            key: x509.public_key().map_or_else(
                |e| {
                    warn!(
                        "CBOM: the public key of certificate {} cannot be read, classified \
                         unknown: {e}",
                        distinguished_name(x509.subject_name())
                    );
                    classify_key(None, None, None)
                },
                |k| classify_public_key(&k),
            ),
        }
    }
}

fn distinguished_name(name: &X509NameRef) -> String {
    name.entries()
        .map(|entry| {
            format!(
                "{}={}",
                entry.object().nid().short_name().unwrap_or("?"),
                entry.data().to_string().unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn asn1_time(time: &Asn1TimeRef) -> Option<String> {
    let diff = Asn1Time::from_unix(0).ok()?.diff(time).ok()?;
    rfc3339(
        OffsetDateTime::UNIX_EPOCH
            + Duration::days(i64::from(diff.days))
            + Duration::seconds(i64::from(diff.secs)),
    )
}

/// One managed object, reduced to what the CBOM reports.
struct Asset<'a> {
    uid: &'a str,
    state: State,
    attributes: &'a Attributes,
    algorithm: AlgorithmClass,
    certificate: Option<CertificateInfo>,
}

impl<'a> Asset<'a> {
    fn new(uid: &'a str, state: State, attributes: &'a Attributes) -> Self {
        Self {
            uid,
            state,
            attributes,
            algorithm: classify_key(
                attributes.cryptographic_algorithm,
                attributes.cryptographic_length,
                attributes
                    .cryptographic_domain_parameters
                    .as_ref()
                    .and_then(|p| p.recommended_curve),
            ),
            certificate: None,
        }
    }

    /// A certificate is only as safe as its public key and its signature.
    fn safety(&self) -> QuantumSafety {
        self.certificate
            .as_ref()
            .map_or(self.algorithm.safety, |c| {
                c.key.safety.worst(c.signature.safety)
            })
    }

    /// The `cryptographic-asset` component; registers the algorithm it refers to.
    fn component(
        &self,
        vendor_id: &str,
        owner: Option<&str>,
        algorithms: &mut BTreeMap<String, AlgorithmClass>,
    ) -> Value {
        let attributes = self.attributes;
        let algorithm = self
            .certificate
            .as_ref()
            .map_or(&self.algorithm, |c| &c.key);
        let algorithm_ref = algorithm.bom_ref();
        let algorithm_name = algorithm.name.as_str();
        algorithms
            .entry(algorithm_ref.clone())
            .or_insert_with(|| algorithm.clone());
        if let Some(cert) = &self.certificate {
            algorithms
                .entry(cert.signature.bom_ref())
                .or_insert_with(|| cert.signature.clone());
        }
        let safety = self.safety();
        let object_type = attributes
            .object_type
            .map_or_else(|| "unknown".to_owned(), |t| format!("{t:?}"));

        let mut properties = vec![
            prop("cosmian:object-type", &object_type),
            prop("cosmian:algorithm", algorithm_name),
            prop("cosmian:state", &format!("{:?}", self.state)),
            prop("cosmian:quantum-safety", safety.as_str()),
            prop("cosmian:quantum-vulnerable", &safety.is_flagged()),
            prop(
                "cosmian:hsm-resident",
                &ObjectHandle::from(self.uid).is_hsm(),
            ),
        ];
        if let Some(owner) = owner {
            properties.push(prop("cosmian:owner", owner));
        }
        if let Some(mask) = attributes.cryptographic_usage_mask {
            properties.push(prop("cosmian:usage-mask", &mask));
        }
        // system tags (`_kk`, `_sk`, ...) are bookkeeping, not user tags
        let mut tags: Vec<String> = attributes
            .get_tags(vendor_id)
            .into_iter()
            .filter(|tag| !tag.starts_with('_'))
            .collect();
        tags.sort_unstable();
        properties.extend(tags.iter().map(|tag| prop("cosmian:tag", tag)));

        let name = attributes
            .name
            .as_ref()
            .and_then(|names| names.first())
            .map_or(self.uid, |n| n.name_value.as_str());
        let bom_ref = format!("asset-{}", self.uid);
        // a prefix no asset (`asset-`) or algorithm (`alg-`) reference uses: never collides
        let public_key_ref = format!("public-key-{}", self.uid);
        let crypto_properties = self.certificate.as_ref().map_or_else(
            || {
                let mut material = Map::new();
                material.insert(
                    "type".to_owned(),
                    material_type(attributes.object_type).into(),
                );
                material.insert("id".to_owned(), self.uid.into());
                material.insert("state".to_owned(), cbom_state(self.state).into());
                material.insert("algorithmRef".to_owned(), algorithm_ref.as_str().into());
                for (key, date) in [
                    ("creationDate", attributes.initial_date),
                    ("activationDate", attributes.activation_date),
                    ("updateDate", attributes.last_change_date),
                    ("expirationDate", attributes.deactivation_date),
                ] {
                    if let Some(date) = date.and_then(rfc3339) {
                        material.insert(key.to_owned(), date.into());
                    }
                }
                if let Some(size) = attributes.cryptographic_length {
                    material.insert("size".to_owned(), size.into());
                }
                json!({ "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material })
            },
            |cert| {
                properties.push(prop("cosmian:signature-algorithm", &cert.signature.name));
                json!({
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": cert.subject,
                        "issuerName": cert.issuer,
                        "notValidBefore": cert.not_before,
                        "notValidAfter": cert.not_after,
                        "signatureAlgorithmRef": cert.signature.bom_ref(),
                        "subjectPublicKeyRef": public_key_ref,
                        "certificateFormat": "X.509",
                    },
                })
            },
        );
        let mut component = json!({
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": name,
            "cryptoProperties": crypto_properties,
            "properties": properties,
        });
        // The subject public key is nested in its certificate: it is not a managed object, so
        // consumers that count the top-level assets do not count it.
        if self.certificate.is_some()
            && let Some(component) = component.as_object_mut()
        {
            component.insert(
                "components".to_owned(),
                json!([{
                    "type": "cryptographic-asset",
                    "bom-ref": public_key_ref,
                    "name": format!("{name} public key"),
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": {
                            "type": "public-key",
                            "algorithmRef": algorithm_ref,
                        },
                    },
                }]),
            );
        }
        component
    }
}

/// `CycloneDX` `relatedCryptoMaterialProperties.type` of a KMIP object type.
const fn material_type(object_type: Option<ObjectType>) -> &'static str {
    match object_type {
        Some(ObjectType::SymmetricKey) => "secret-key",
        Some(ObjectType::PrivateKey) => "private-key",
        Some(ObjectType::PublicKey) => "public-key",
        Some(ObjectType::SplitKey | ObjectType::PGPKey) => "key",
        _ => "other",
    }
}

/// `CycloneDX` `relatedCryptoMaterialProperties.state` of a KMIP state.
const fn cbom_state(state: State) -> &'static str {
    match state {
        State::PreActive => "pre-activation",
        State::Active => "active",
        State::Deactivated => "deactivated",
        State::Compromised => "compromised",
        State::Destroyed | State::Destroyed_Compromised => "destroyed",
    }
}

/// An `algorithm` component, referred to by the assets through its `bom-ref`.
fn algorithm_component(algorithm: &AlgorithmClass) -> Value {
    let mut algorithm_properties = Map::new();
    algorithm_properties.insert("primitive".to_owned(), algorithm.primitive.into());
    if let Some(parameter_set) = &algorithm.parameter_set {
        algorithm_properties.insert(
            "parameterSetIdentifier".to_owned(),
            parameter_set.clone().into(),
        );
    }
    if let Some(level) = algorithm.nist_level {
        algorithm_properties.insert("nistQuantumSecurityLevel".to_owned(), level.into());
    }
    json!({
        "type": "cryptographic-asset",
        "bom-ref": algorithm.bom_ref(),
        "name": algorithm.name,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": algorithm_properties,
        },
        "properties": [
            prop("cosmian:quantum-safety", algorithm.safety.as_str()),
            prop("cosmian:quantum-vulnerable", &algorithm.safety.is_flagged()),
        ],
    })
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::{
        CryptographicAlgorithm, RecommendedCurve,
    };

    use super::*;

    fn attributes(
        algorithm: CryptographicAlgorithm,
        length: i32,
        object_type: ObjectType,
    ) -> Attributes {
        Attributes {
            cryptographic_algorithm: Some(algorithm),
            cryptographic_length: Some(length),
            object_type: Some(object_type),
            ..Attributes::default()
        }
    }

    #[test]
    fn key_component_reports_metadata_and_no_key_material() {
        let attrs = attributes(CryptographicAlgorithm::AES, 128, ObjectType::SymmetricKey);
        let asset = Asset::new("uid-1", State::Active, &attrs);
        let mut algorithms = BTreeMap::new();
        let component = asset.component("cosmian", None, &mut algorithms);
        assert_eq!(
            component["cryptoProperties"]["assetType"],
            "related-crypto-material"
        );
        let material = &component["cryptoProperties"]["relatedCryptoMaterialProperties"];
        assert_eq!(material["type"], "secret-key");
        assert_eq!(material["state"], "active");
        assert_eq!(material["size"], 128);
        assert!(
            material.get("value").is_none(),
            "key material must never be exported"
        );
        assert_eq!(material["algorithmRef"], "alg-aes-128");
        assert!(algorithms.contains_key("alg-aes-128"));
        // AES-128 is flagged
        assert!(component["properties"].as_array().is_some_and(|p| {
            p.iter()
                .any(|v| v["name"] == "cosmian:quantum-vulnerable" && v["value"] == "true")
        }));
    }

    #[test]
    fn ec_key_uses_curve_and_is_vulnerable() {
        let mut attrs = attributes(CryptographicAlgorithm::ECDSA, 256, ObjectType::PrivateKey);
        attrs.cryptographic_domain_parameters = Some(
            cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_types::CryptographicDomainParameters {
                qlength: Some(256),
                recommended_curve: Some(RecommendedCurve::P256),
            },
        );
        let asset = Asset::new("uid-2", State::PreActive, &attrs);
        assert_eq!(asset.algorithm.name, "ECDSA-P256");
        assert_eq!(asset.safety(), QuantumSafety::Vulnerable);
        assert_eq!(cbom_state(State::PreActive), "pre-activation");
    }

    #[test]
    fn certificate_is_classified_from_its_der() {
        use openssl::{
            asn1::Asn1Time,
            ec::{EcGroup, EcKey},
            hash::MessageDigest,
            nid::Nid,
            pkey::PKey,
            x509::{X509Builder, X509NameBuilder},
        };
        let key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "inventory.test").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let info = CertificateInfo::new(&builder.build());
        assert_eq!(info.subject, "CN=inventory.test");
        assert_eq!(info.key.name, "ECDSA-prime256v1");
        assert_eq!(info.signature.safety, QuantumSafety::Vulnerable);
        assert!(info.not_before.is_some() && info.not_after.is_some());

        // the certificate points to its signature algorithm and to its nested public key
        let attrs = Attributes {
            object_type: Some(ObjectType::Certificate),
            ..Attributes::default()
        };
        let mut asset = Asset::new("cert-1", State::Active, &attrs);
        asset.certificate = Some(info);
        let mut algorithms = BTreeMap::new();
        let component = asset.component("cosmian", None, &mut algorithms);
        let properties = &component["cryptoProperties"]["certificateProperties"];
        assert_eq!(properties["signatureAlgorithmRef"], "alg-ecdsa-with-sha256");
        assert!(algorithms.contains_key("alg-ecdsa-with-sha256"));
        assert_eq!(properties["subjectPublicKeyRef"], "public-key-cert-1");
        let public_key = &component["components"][0];
        assert_eq!(public_key["bom-ref"], "public-key-cert-1");
        let material = &public_key["cryptoProperties"]["relatedCryptoMaterialProperties"];
        assert_eq!(material["type"], "public-key");
        assert_eq!(material["algorithmRef"], "alg-ecdsa-prime256v1");
        assert!(algorithms.contains_key("alg-ecdsa-prime256v1"));
    }

    use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_2_1::kmip_operations::Create;

    use crate::tests::test_utils::{https_clap_config, test_kms, test_kms_with_config};

    #[test]
    fn hsm_key_visible_to_its_instance_admin_or_when_granted() {
        // admin of `hsm::a` only, no grant at all
        let mut options = FindOptions {
            hsm_admin_prefixes: std::sync::Arc::new(["hsm::a".to_owned()].into()),
            hsm_granted_uids: Some(std::sync::Arc::default()),
            ..FindOptions::default()
        };
        assert!(hsm_key_visible(
            ObjectHandle::from("hsm::a::0::k1"),
            &options
        ));
        assert!(!hsm_key_visible(
            ObjectHandle::from("hsm::b::0::k2"),
            &options
        ));
        // a grant on another instance's key makes just that key visible
        options.hsm_granted_uids = Some(std::sync::Arc::new(["hsm::b::0::k2".to_owned()].into()));
        assert!(hsm_key_visible(
            ObjectHandle::from("hsm::b::0::k2"),
            &options
        ));
        assert!(!hsm_key_visible(
            ObjectHandle::from("hsm::b::0::k3"),
            &options
        ));
        // no restriction: administrator of every instance
        options.hsm_granted_uids = None;
        assert!(hsm_key_visible(
            ObjectHandle::from("hsm::b::0::k3"),
            &options
        ));
    }

    async fn create_aes(kms: &KMS, user: &UserId, length: i32, tags: &[&str]) -> KResult<String> {
        let mut attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(length),
            ..Attributes::default()
        };
        attributes.set_tags(kms.vendor_id(), tags)?;
        Ok(kms
            .create(
                Create {
                    object_type: ObjectType::SymmetricKey,
                    attributes,
                    protection_storage_masks: None,
                },
                user,
            )
            .await?
            .unique_identifier
            .to_string())
    }

    /// Self-signed ML-DSA-65 certificate (public data only), made with OpenSSL 3.6.
    #[cfg(feature = "non-fips")]
    #[test]
    fn ml_dsa_certificate_is_safe() {
        let pem = include_bytes!("test_mldsa65_cert.pem");
        let info = CertificateInfo::new(&X509::from_pem(pem).unwrap());
        assert_eq!(info.key.name, "ML-DSA-65");
        assert_eq!(info.key.safety, QuantumSafety::Safe);
        assert_eq!(info.signature.safety, QuantumSafety::Safe);
        assert_eq!(info.signature.bom_ref(), info.key.bom_ref());
    }

    fn query() -> CbomQuery {
        CbomQuery {
            owner: None,
            tags: vec![],
            state: None,
            offset: 0,
            limit: MAX_CBOM_PAGE,
        }
    }

    /// The `bom-ref`s of the assets (not the algorithms) of a CBOM page.
    fn asset_refs(cbom: &Value) -> Vec<String> {
        cbom["components"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|c| c["cryptoProperties"]["assetType"] != "algorithm")
            .filter_map(|c| c["bom-ref"].as_str().map(str::to_owned))
            .collect()
    }

    fn metadata_property(cbom: &Value, name: &str) -> Option<String> {
        cbom["metadata"]["properties"]
            .as_array()?
            .iter()
            .find(|p| p["name"] == name)
            .and_then(|p| p["value"].as_str().map(str::to_owned))
    }

    #[tokio::test]
    async fn export_lists_only_visible_objects_and_never_key_material() -> KResult<()> {
        let kms = test_kms().await?;
        let alice = UserId::from("cbom-alice@example.com");
        let bob = UserId::from("cbom-bob@example.com");
        let alice_key = create_aes(&kms, &alice, 128, &[]).await?;
        let bob_key = create_aes(&kms, &bob, 256, &[]).await?;

        let alice_cbom = cbom(&kms, &alice, &query()).await?;
        assert_eq!(asset_refs(&alice_cbom), [format!("asset-{alice_key}")]);
        let bob_cbom = cbom(&kms, &bob, &query()).await?;
        assert_eq!(asset_refs(&bob_cbom), [format!("asset-{bob_key}")]);

        // AES-128 is flagged, AES-256 is not
        assert_eq!(
            metadata_property(&alice_cbom, "cosmian:cbom-at-risk").as_deref(),
            Some("1")
        );
        assert_eq!(
            metadata_property(&bob_cbom, "cosmian:cbom-safe").as_deref(),
            Some("1")
        );

        // the key bytes (hex or base64) never appear in the document
        let bytes = crate::tests::test_utils::unwrapped_key_bytes(&kms, &alice_key, &alice).await?;
        let text = alice_cbom.to_string().to_ascii_lowercase();
        assert!(!text.contains(&hex::encode(&*bytes)));

        // another owner can only be exported by a Crypto Officer
        let other = CbomQuery {
            owner: Some(bob.to_string()),
            ..query()
        };
        assert!(matches!(
            cbom(&kms, &alice, &other).await,
            Err(KmsError::Unauthorized(_))
        ));
        let own = CbomQuery {
            owner: Some(alice.to_string()),
            ..query()
        };
        assert_eq!(asset_refs(&cbom(&kms, &alice, &own).await?).len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn export_filters_by_tag_and_state_and_paginates() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("cbom-pages@example.com");
        let tagged = create_aes(&kms, &user, 256, &["cbom-tag"]).await?;
        for _ in 0..2 {
            create_aes(&kms, &user, 256, &[]).await?;
        }

        let by_tag = CbomQuery {
            tags: vec!["cbom-tag".to_owned()],
            ..query()
        };
        let cbom_tag = cbom(&kms, &user, &by_tag).await?;
        assert_eq!(asset_refs(&cbom_tag), [format!("asset-{tagged}")]);
        assert!(
            cbom_tag.to_string().contains("cbom-tag"),
            "tags are reported"
        );

        let active = CbomQuery {
            state: Some(State::Active),
            ..query()
        };
        assert_eq!(asset_refs(&cbom(&kms, &user, &active).await?).len(), 0);
        let pre_active = CbomQuery {
            state: Some(State::PreActive),
            ..query()
        };
        assert_eq!(asset_refs(&cbom(&kms, &user, &pre_active).await?).len(), 3);

        // pages of 2: disjoint, the cursor is present only while assets remain
        let first = cbom(
            &kms,
            &user,
            &CbomQuery {
                limit: 2,
                ..query()
            },
        )
        .await?;
        assert_eq!(
            metadata_property(&first, "cosmian:cbom-next-offset").as_deref(),
            Some("2")
        );
        let second = cbom(
            &kms,
            &user,
            &CbomQuery {
                offset: 2,
                limit: 2,
                ..query()
            },
        )
        .await?;
        assert!(metadata_property(&second, "cosmian:cbom-next-offset").is_none());
        let mut all = asset_refs(&first);
        all.extend(asset_refs(&second));
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 3);

        for bad in [0, MAX_CBOM_PAGE + 1] {
            assert!(matches!(
                cbom(
                    &kms,
                    &user,
                    &CbomQuery {
                        limit: bad,
                        ..query()
                    }
                )
                .await,
                Err(KmsError::InvalidRequest(_))
            ));
        }

        // destroyed objects are omitted unless the state filter asks for them
        kms.database.update_state(&tagged, State::Destroyed).await?;
        assert_eq!(asset_refs(&cbom(&kms, &user, &query()).await?).len(), 2);
        let destroyed = CbomQuery {
            state: Some(State::Destroyed),
            ..query()
        };
        assert_eq!(
            asset_refs(&cbom(&kms, &user, &destroyed).await?),
            [format!("asset-{tagged}")]
        );
        Ok(())
    }

    /// The tags reported are the indexed ones, not a stale tag copy in the stored attributes.
    #[tokio::test]
    async fn reports_the_indexed_tags_not_a_stale_copy() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("cbom-stale-tags@example.com");
        let uid = create_aes(&kms, &user, 256, &["indexed-tag"]).await?;
        let owm = kms
            .database
            .retrieve_object(&uid)
            .await?
            .expect("the key is stored");
        let mut attributes = owm.attributes().clone();
        attributes.set_tags(kms.vendor_id(), ["stale-copy"])?;
        kms.database
            .update_object(&uid, owm.object(), &attributes, None)
            .await?;

        let cbom = cbom(&kms, &user, &query()).await?.to_string();
        assert!(cbom.contains("indexed-tag"), "{cbom}");
        assert!(!cbom.contains("stale-copy"), "{cbom}");
        Ok(())
    }

    #[tokio::test]
    async fn granted_object_is_listed_only_with_get_or_get_attributes() -> KResult<()> {
        let kms = test_kms().await?;
        let owner = UserId::from("cbom-grantor@example.com");
        let user = UserId::from("cbom-grantee@example.com");
        let mut listed = Vec::new();
        // the Encrypt-only grants are the newest: they must not crowd out the readable ones
        for operation in [
            KmipOperation::Get,
            KmipOperation::GetAttributes,
            KmipOperation::Encrypt,
            KmipOperation::Encrypt,
        ] {
            let uid = create_aes(&kms, &owner, 256, &[]).await?;
            kms.database
                .grant_operations(&uid, &user, HashSet::from([operation]))
                .await?;
            if operation != KmipOperation::Encrypt {
                listed.push(format!("asset-{uid}"));
            }
        }
        listed.sort();
        let mut refs = asset_refs(&cbom(&kms, &user, &query()).await?);
        refs.sort();
        assert_eq!(refs, listed);

        // pages of one: both readable assets, one per page, then no cursor
        let page = |offset| CbomQuery {
            offset,
            limit: 1,
            ..query()
        };
        let first = cbom(&kms, &user, &page(0)).await?;
        assert_eq!(
            metadata_property(&first, "cosmian:cbom-next-offset").as_deref(),
            Some("1")
        );
        let second = cbom(&kms, &user, &page(1)).await?;
        assert!(metadata_property(&second, "cosmian:cbom-next-offset").is_none());
        let mut paged = asset_refs(&first);
        paged.extend(asset_refs(&second));
        paged.sort();
        assert_eq!(paged, listed);
        Ok(())
    }

    #[tokio::test]
    async fn reports_the_effective_state_and_filters_on_the_stored_one() -> KResult<()> {
        let kms = test_kms().await?;
        let user = UserId::from("cbom-lifecycle@example.com");
        let now = OffsetDateTime::now_utc();
        let attributes = Attributes {
            cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
            cryptographic_length: Some(256),
            activation_date: Some(now - Duration::seconds(5)),
            deactivation_date: Some(now + Duration::seconds(1)),
            ..Attributes::default()
        };
        let uid = kms
            .create(
                Create {
                    object_type: ObjectType::SymmetricKey,
                    attributes,
                    protection_storage_masks: None,
                },
                &user,
            )
            .await?
            .unique_identifier
            .to_string();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;

        // stored Active, past its Deactivation Date: matched as Active, reported as deactivated
        let active = CbomQuery {
            state: Some(State::Active),
            ..query()
        };
        let document = cbom(&kms, &user, &active).await?;
        assert_eq!(asset_refs(&document), [format!("asset-{uid}")]);
        let asset = document["components"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|c| c["bom-ref"] == format!("asset-{uid}"));
        assert_eq!(
            asset.map(|c| &c["cryptoProperties"]["relatedCryptoMaterialProperties"]["state"]),
            Some(&json!("deactivated"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn configured_crypto_officer_role_restricts_and_unlocks_the_inventory() -> KResult<()> {
        let mut config = https_clap_config();
        config.roles.crypto_officer_users = Some(vec!["cbom-co@example.com".to_owned()]);
        let kms = test_kms_with_config(config).await?;
        let officer = UserId::from("cbom-co@example.com");
        let user = UserId::from("cbom-user@example.com");
        create_aes(&kms, &officer, 256, &[]).await?;
        create_aes(&kms, &officer, 128, &[]).await?;

        assert!(matches!(
            cbom(&kms, &user, &query()).await,
            Err(KmsError::Unauthorized(_))
        ));
        // the active Crypto Officer sees every owner, and may filter on another one
        assert_eq!(asset_refs(&cbom(&kms, &officer, &query()).await?).len(), 2);
        let owned_by_user = CbomQuery {
            owner: Some(user.to_string()),
            ..query()
        };
        assert_eq!(
            asset_refs(&cbom(&kms, &officer, &owned_by_user).await?).len(),
            0
        );
        Ok(())
    }
}
