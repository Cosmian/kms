//! Live 2-node test of the copies of a UID created in two regions (#1906) against real
//! pgEdge/Spock-replicated `PostgreSQL`.
//!
//! Orchestrated by `mise run test:db:pgedge`; requires the `pgedge-1`/`pgedge-2` Docker Compose
//! services. The database layer (staging, publication, deletion of the staged row) is covered by
//! `test_db_pgedge_active_active` (scenario S20) of `cosmian_kms_server_database`; this test
//! drives the server: two regions re-key the same key while partitioned, as two leaders whose
//! fencing failed do, and each encrypts with its own successor.

use std::sync::Arc;

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::State,
    kmip_2_1::{
        extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
        kmip_attributes::{Attribute, Attributes},
        kmip_operations::{GetAttributes, Locate, ReKey, SetAttribute},
        kmip_types::{
            CryptographicAlgorithm, Link, LinkType, LinkedObjectIdentifier, RotateName,
            UniqueIdentifier,
        },
        requests::symmetric_key_create_request,
    },
};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, SdkMeterProvider};
use uuid::Uuid;

use crate::{
    config::RegionRole,
    core::{
        KMS,
        creation_conflicts::publish_creation_conflict_copies,
        otel_metrics::tests::{last_counter_u64, setup_observing_metrics},
    },
    middlewares::UserId,
    result::KResult,
    tests::{
        pgedge_negative_tests::{
            ctx, decrypt, encrypt, heal, partition, pgedge_urls, region_config, server_err,
            start_regions, state, uid_of,
        },
        test_utils::{pgedge_admin_client, sync_spock_both, test_kms_with_metrics},
    },
};

const COUNTER: &str = "kms.region.creation_conflicts.total";

/// A region KMS whose metrics are kept in memory, so that the test can read the counter.
struct ObservedRegion {
    kms: Arc<KMS>,
    provider: SdkMeterProvider,
    exporter: InMemoryMetricExporter,
}

impl ObservedRegion {
    /// A new KMS instance on the region database, with empty object caches: a restarted node.
    async fn start(url: &str, region_role: RegionRole) -> KResult<Self> {
        let (metrics, provider, exporter) = setup_observing_metrics();
        Ok(Self {
            kms: test_kms_with_metrics(region_config(url, region_role), metrics).await?,
            provider,
            exporter,
        })
    }

    fn conflicts_counted(&self) -> KResult<u64> {
        self.provider
            .force_flush()
            .map_err(|e| server_err(format!("metrics flush: {e}")))?;
        Ok(last_counter_u64(&self.exporter, COUNTER))
    }
}

/// The copy UIDs staged on one node for the contested `uid`.
async fn staged_copies(client: &tokio_postgres::Client, uid: &str) -> KResult<Vec<String>> {
    Ok(client
        .query(
            "SELECT copy_uid FROM object_creation_conflicts WHERE object_id = $1",
            &[&uid],
        )
        .await
        .map_err(|e| server_err(format!("staged rows of {uid}: {e}")))?
        .iter()
        .map(|row| row.get(0))
        .collect())
}

async fn rekey(kms: &KMS, owner: &UserId, uid: &str) -> KResult<String> {
    Ok(kms
        .rekey(
            ReKey {
                unique_identifier: Some(uid_of(uid)),
                ..ReKey::default()
            },
            owner,
        )
        .await?
        .unique_identifier
        .to_string())
}

async fn attributes(kms: &KMS, owner: &UserId, uid: &str) -> KResult<Attributes> {
    Ok(kms
        .get_attributes(
            GetAttributes {
                unique_identifier: Some(uid_of(uid)),
                attribute_reference: None,
            },
            owner,
        )
        .await?
        .attributes)
}

/// The objects that have a `ReplacementObjectLink` to `uid`.
async fn replaced_by(kms: &KMS, owner: &UserId, uid: &str) -> KResult<Vec<String>> {
    let response = kms
        .locate(
            Locate {
                attributes: Attributes {
                    link: Some(vec![Link {
                        link_type: LinkType::ReplacementObjectLink,
                        linked_object_identifier: LinkedObjectIdentifier::TextString(
                            uid.to_owned(),
                        ),
                    }]),
                    ..Attributes::default()
                },
                ..Locate::default()
            },
            owner,
        )
        .await?;
    Ok(response
        .unique_identifier
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect())
}

/// Issue acceptance (#1906): both regions rotate the same key while partitioned and each
/// encrypts with its own successor `<name>@1`. After the heal and the publication job, both
/// messages decrypt on both nodes: the one of the region whose row replication kept with the
/// contested UID, the other with the Deactivated copy, which links to the contested UID. The
/// copy is counted once, by the region that published it.
#[ignore = "Orchestrated by `mise run test:db:pgedge` (requires the pgedge Docker Compose profile)."]
#[tokio::test]
async fn test_pgedge_rotation_successor_conflict_decrypts_in_both_regions() -> KResult<()> {
    cosmian_logger::log_init(option_env!("RUST_LOG"));
    let (url1, url2) = pgedge_urls();

    let (kms_a, kms_b) = start_regions(&url1, &url2).await?;
    let c1 = pgedge_admin_client(&url1).await?;
    let c2 = pgedge_admin_client(&url2).await?;
    // Re-enable the links an earlier failed run may have left disabled.
    heal(&c1, &c2).await?;
    // The databases are shared and never cleared: publish what earlier runs left staged, so that
    // the counter below counts this scenario only.
    publish_creation_conflict_copies(&kms_a).await;
    publish_creation_conflict_copies(&kms_b).await;

    let owner = UserId::from(format!("mr-conflict-{}", Uuid::new_v4()));
    let keyset = format!("mr-conflict-{}", Uuid::new_v4().simple());
    kms_a
        .create(
            symmetric_key_create_request(
                VENDOR_ID_COSMIAN,
                Some(UniqueIdentifier::TextString(keyset.clone())),
                256,
                CryptographicAlgorithm::AES,
                EMPTY_TAGS,
                false,
                None,
            )?,
            &owner,
        )
        .await?;
    kms_a
        .set_attribute(
            SetAttribute {
                unique_identifier: Some(uid_of(&keyset)),
                new_attribute: Attribute::RotateName(RotateName::text(&keyset)),
            },
            &owner,
        )
        .await?;
    sync_spock_both(&c1, &c2).await?;

    // Split brain: both regions rotate the key from the same generation.
    partition(&c1, &c2, true).await?;
    let successor_a = ctx("rekey a", rekey(&kms_a, &owner, &keyset).await)?;
    let successor_b = ctx("rekey b", rekey(&kms_b, &owner, &keyset).await)?;
    let contested = format!("{keyset}@1");
    assert_eq!(successor_a, contested, "rotation successor of region a");
    assert_eq!(successor_b, contested, "rotation successor of region b");
    let ct_a = ctx(
        "encrypt a",
        encrypt(&kms_a, &owner, &contested, b"region-a").await,
    )?;
    let ct_b = ctx(
        "encrypt b",
        encrypt(&kms_b, &owner, &contested, b"region-b").await,
    )?;
    heal(&c1, &c2).await?;
    drop((kms_a, kms_b));

    // Exactly one node staged the discarded creation: the region whose row lost.
    let staged_1 = staged_copies(&c1, &contested).await?;
    let staged_2 = staged_copies(&c2, &contested).await?;
    let (loser_is_a, copy_uid) = match (staged_1.as_slice(), staged_2.as_slice()) {
        ([copy], []) => (true, copy.clone()),
        ([], [copy]) => (false, copy.clone()),
        _ => {
            return Err(server_err(format!(
                "expected one staged row on one node, got {} on pgedge1 and {} on pgedge2",
                staged_1.len(),
                staged_2.len()
            )));
        }
    };
    let (ct_kept, msg_kept, ct_lost, msg_lost): (_, &[u8], _, &[u8]) = if loser_is_a {
        (&ct_b, b"region-b", &ct_a, b"region-a")
    } else {
        (&ct_a, b"region-a", &ct_b, b"region-b")
    };

    // Restarted nodes: a node of the losing region can keep serving the discarded material
    // under the contested UID from its object cache until then (documented limit).
    let region_a = ObservedRegion::start(&url1, RegionRole::Leader).await?;
    let region_b = ObservedRegion::start(&url2, RegionRole::Follower).await?;
    let (loser, winner) = if loser_is_a {
        (&region_a, &region_b)
    } else {
        (&region_b, &region_a)
    };

    // The publication job of both regions (the cron runs it every minute in each region).
    publish_creation_conflict_copies(&winner.kms).await;
    publish_creation_conflict_copies(&loser.kms).await;
    sync_spock_both(&c1, &c2).await?;
    // Idempotent: the staged row is gone, a second run publishes and counts nothing.
    publish_creation_conflict_copies(&loser.kms).await;
    for (name, client) in [("pgedge1", &c1), ("pgedge2", &c2)] {
        let left = staged_copies(client, &contested).await?;
        assert!(
            left.is_empty(),
            "{name} still stages {left:?} after publication"
        );
    }
    assert_eq!(
        loser.conflicts_counted()?,
        1,
        "counter of the publishing region"
    );
    assert_eq!(
        winner.conflicts_counted()?,
        0,
        "counter of the other region"
    );

    for (name, region) in [("a", &region_a), ("b", &region_b)] {
        let kms = &region.kms;
        assert_eq!(
            ctx(
                &format!("decrypt the kept message with the contested UID on {name}"),
                decrypt(kms, &owner, &contested, ct_kept).await,
            )?,
            msg_kept
        );
        assert_eq!(
            ctx(
                &format!("decrypt the discarded message with the copy on {name}"),
                decrypt(kms, &owner, &copy_uid, ct_lost).await,
            )?,
            msg_lost
        );
        // The discarded message no longer decrypts with the contested UID.
        assert!(
            decrypt(kms, &owner, &contested, ct_lost).await.is_err(),
            "the discarded message decrypted with the contested UID on {name}"
        );
        // The copy is Deactivated: it never protects new data.
        assert_eq!(
            state(kms, &copy_uid).await?,
            State::Deactivated,
            "copy on {name}"
        );
        assert!(
            encrypt(kms, &owner, &copy_uid, b"x").await.is_err(),
            "the Deactivated copy encrypted on {name}"
        );
        let copy_attributes = attributes(kms, &owner, &copy_uid).await?;
        assert_eq!(
            copy_attributes.get_link(LinkType::ReplacementObjectLink),
            Some(LinkedObjectIdentifier::TextString(contested.clone())),
            "link of the copy on {name}"
        );
        assert!(
            copy_attributes.rotate_name.is_none(),
            "the copy is in the keyset on {name}"
        );
        // The operator finds the copy with a Locate on the link to the contested UID, next to
        // the predecessor that the rotation also linked to it.
        let found = replaced_by(kms, &owner, &contested).await?;
        assert!(
            found.contains(&copy_uid) && found.contains(&keyset),
            "Locate by ReplacementObjectLink on {name} returned {found:?}"
        );
    }
    Ok(())
}
