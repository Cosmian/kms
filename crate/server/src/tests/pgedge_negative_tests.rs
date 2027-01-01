//! Live 2-node multi-region negative-scenario tests (replication partition, region outage)
//! against real pgEdge/Spock-replicated `PostgreSQL`.
//!
//! Orchestrated by `mise run test:db:pgedge` and `mise run test:db:multi-region-guards`;
//! requires the `pgedge-1`/`pgedge-2` Docker Compose services. Only convergence is asserted
//! where the documented limitations apply (which concurrent write wins, how much a region
//! overspends a Usage Limit): both regions must end identical.

use std::{
    future::Future,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use cosmian_kms_access::access::Access;
use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{BlockCipherMode, RevocationReason, RevocationReasonCode, State},
    kmip_2_1::{
        KmipOperation,
        extra::tagging::{EMPTY_TAGS, VENDOR_ID_COSMIAN},
        kmip_attributes::{Attribute, Attributes},
        kmip_operations::{
            Create, Decrypt, Destroy, Encrypt, EncryptResponse, Get, GetAttributes, Revoke,
            SetAttribute,
        },
        kmip_types::{
            CryptographicAlgorithm, CryptographicParameters, UniqueIdentifier, UsageLimits,
            UsageLimitsUnit,
        },
        requests::symmetric_key_create_request,
    },
};
use uuid::Uuid;

use crate::{
    config::{ClapConfig, MainDBConfig, RegionRole},
    core::{
        KMS,
        operations::generate_crl::{
            CrlRequester, clear_generated_crl_cache_for_tests, generate_crl, get_cached_crl,
        },
    },
    error::KmsError,
    middlewares::UserId,
    result::KResult,
    tests::{
        crl_tests::{
            CA_EXT, LEAF_EXT, cert_serial, certify, get_cert_der, revoke_cert, revoked_serials,
        },
        test_utils::{
            pgedge_admin_client, set_spock_link, sync_spock_both, sync_spock_one,
            test_kms_with_config, wait_spock_replicating, wire_spock_bidirectional,
        },
    },
};

type Pg = tokio_postgres::Client;

pub(super) fn pgedge_urls() -> (String, String) {
    (
        std::env::var("KMS_PGEDGE_1_URL")
            .unwrap_or_else(|_| "postgresql://kms:kms@127.0.0.1:6432/kms".to_owned()),
        std::env::var("KMS_PGEDGE_2_URL")
            .unwrap_or_else(|_| "postgresql://kms:kms@127.0.0.1:6433/kms".to_owned()),
    )
}

pub(super) fn server_err(msg: impl Into<String>) -> KmsError {
    KmsError::ServerError(msg.into())
}

/// Prefix the error of a step that must succeed with the step label.
pub(super) fn ctx<T>(label: &str, result: KResult<T>) -> KResult<T> {
    result.map_err(|e| server_err(format!("{label}: {e}")))
}

/// The configuration of a region KMS on a shared pgEdge node. `clear_database` is off: deletes
/// would replicate and erase the state of the other tests.
pub(super) fn region_config(url: &str, region_role: RegionRole) -> ClapConfig {
    ClapConfig {
        db: MainDBConfig {
            database_type: Some("postgresql".to_owned()),
            database_url: Some(url.to_owned()),
            sqlite_path: PathBuf::new(),
            clear_database: false,
            ..Default::default()
        },
        region_role,
        kms_public_url: Some("https://kms.example.com".to_owned()),
        ..Default::default()
    }
}

/// A region KMS on a shared pgEdge node (see [`region_config`]).
async fn make_region_kms(url: &str, region_role: RegionRole) -> KResult<Arc<KMS>> {
    test_kms_with_config(region_config(url, region_role)).await
}

pub(super) fn uid_of(uid: &str) -> UniqueIdentifier {
    UniqueIdentifier::TextString(uid.to_owned())
}

async fn create_key(kms: &KMS, owner: &UserId, create: Create) -> KResult<String> {
    Ok(kms
        .create(create, owner)
        .await?
        .unique_identifier
        .to_string())
}

fn aes_create() -> KResult<Create> {
    Ok(symmetric_key_create_request(
        VENDOR_ID_COSMIAN,
        None,
        256,
        CryptographicAlgorithm::AES,
        EMPTY_TAGS,
        false,
        None,
    )?)
}

async fn aes_key(kms: &KMS, owner: &UserId) -> KResult<String> {
    create_key(kms, owner, aes_create()?).await
}

fn gcm_params() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::AES),
        block_cipher_mode: Some(BlockCipherMode::GCM),
        ..Default::default()
    }
}

pub(super) async fn encrypt(
    kms: &KMS,
    user: &UserId,
    uid: &str,
    data: &[u8],
) -> KResult<EncryptResponse> {
    kms.encrypt(
        Encrypt {
            unique_identifier: Some(uid_of(uid)),
            cryptographic_parameters: Some(gcm_params()),
            data: Some(data.to_vec().into()),
            ..Encrypt::default()
        },
        user,
    )
    .await
}

pub(super) async fn decrypt(
    kms: &KMS,
    user: &UserId,
    uid: &str,
    ct: &EncryptResponse,
) -> KResult<Vec<u8>> {
    let response = kms
        .decrypt(
            Decrypt {
                unique_identifier: Some(uid_of(uid)),
                cryptographic_parameters: Some(gcm_params()),
                data: ct.data.as_ref().map(|d| d.to_vec()),
                i_v_counter_nonce: ct.i_v_counter_nonce.clone(),
                authenticated_encryption_tag: ct.authenticated_encryption_tag.clone(),
                ..Decrypt::default()
            },
            user,
        )
        .await?;
    Ok(response.data.map(|d| d.to_vec()).unwrap_or_default())
}

async fn revoke(kms: &KMS, owner: &UserId, uid: &str, reason: RevocationReasonCode) -> KResult<()> {
    kms.revoke(
        Revoke {
            unique_identifier: Some(uid_of(uid)),
            revocation_reason: RevocationReason {
                revocation_reason_code: reason,
                revocation_message: Some("pgedge negative test".to_owned()),
            },
            compromise_occurrence_date: None,
            cascade: false,
        },
        owner,
    )
    .await?;
    Ok(())
}

async fn destroy(kms: &KMS, owner: &UserId, uid: &str) -> KResult<()> {
    kms.destroy(
        Destroy {
            unique_identifier: Some(uid_of(uid)),
            ..Destroy::default()
        },
        owner,
    )
    .await?;
    Ok(())
}

/// Stored state, read straight from the database: the object cache revalidates a hit only every
/// couple of seconds, so a cached read can lag a replicated change.
pub(super) async fn state(kms: &KMS, uid: &str) -> KResult<State> {
    kms.database
        .retrieve_object_uncached(uid)
        .await?
        .map(|object| object.state())
        .ok_or_else(|| server_err(format!("object {uid} not found")))
}

async fn get(kms: &KMS, user: &UserId, uid: &str) -> KResult<()> {
    kms.get(
        Get {
            unique_identifier: Some(uid_of(uid)),
            ..Get::default()
        },
        user,
    )
    .await?;
    Ok(())
}

async fn get_attributes(kms: &KMS, user: &UserId, uid: &str) -> KResult<Attributes> {
    Ok(kms
        .get_attributes(
            GetAttributes {
                unique_identifier: Some(uid_of(uid)),
                attribute_reference: None,
            },
            user,
        )
        .await?
        .attributes)
}

/// Both regions must serve the same attribute (as a KMIP client sees it, so through the object
/// cache) within 10 s of the heal; returns the converged value. A region that keeps serving its
/// own stale copy fails here.
async fn assert_attribute_converges<T: PartialEq + std::fmt::Debug>(
    label: &str,
    regions: [&KMS; 2],
    user: &UserId,
    uid: &str,
    pick: impl Fn(&Attributes) -> T,
) -> KResult<T> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let a = pick(&get_attributes(regions[0], user, uid).await?);
        let b = pick(&get_attributes(regions[1], user, uid).await?);
        if a == b {
            return Ok(a);
        }
        if Instant::now() >= deadline {
            return Err(server_err(format!(
                "{label}: regions still differ 10s after the heal: a={a:?} b={b:?}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Encrypt must be rejected within the object-cache revalidation window after a heal.
async fn assert_encrypt_rejected(label: &str, kms: &KMS, user: &UserId, uid: &str) -> KResult<()> {
    eventually(label, || async move {
        encrypt(kms, user, uid, b"x").await.is_err()
    })
    .await
}

/// `"UP"` / `"DOWN"` as served by `/health` (the response fields are private to the route).
async fn health(kms: &Arc<KMS>) -> KResult<String> {
    let json = serde_json::to_value(crate::routes::health::health_report(kms).await)
        .map_err(|e| server_err(e.to_string()))?;
    json["status"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| server_err("health response without status"))
}

fn access(uid: &str, user: &UserId, ops: Vec<KmipOperation>) -> Access {
    Access {
        unique_identifier: Some(uid_of(uid)),
        user_id: user.to_string(),
        operation_types: ops,
    }
}

async fn grant(
    kms: &KMS,
    owner: &UserId,
    uid: &str,
    user: &UserId,
    ops: Vec<KmipOperation>,
) -> KResult<()> {
    kms.grant_access(&access(uid, user, ops), owner).await
}

async fn revoke_access(
    kms: &KMS,
    owner: &UserId,
    uid: &str,
    user: &UserId,
    ops: Vec<KmipOperation>,
) -> KResult<()> {
    kms.revoke_access(&access(uid, user, ops), owner).await
}

/// Cut (or restore) the replication link in both directions.
pub(super) async fn partition(c1: &Pg, c2: &Pg, on: bool) -> KResult<()> {
    set_spock_link(c1, "sub_n1_n2", !on).await?;
    set_spock_link(c2, "sub_n2_n1", !on).await
}

/// Restore both links, wait for every subscription to replicate, then for the backlog to apply.
pub(super) async fn heal(c1: &Pg, c2: &Pg) -> KResult<()> {
    partition(c1, c2, false).await?;
    wait_spock_replicating(c1).await?;
    wait_spock_replicating(c2).await?;
    sync_spock_both(c1, c2).await
}

/// Starts both regions with replication wired before the leader stores its internal UID key:
/// Spock does not copy rows that exist before a subscription, and production wires
/// replication before the first start. The followers only create the schema; the key is then
/// written by the leader and has to reach the follower through replication.
pub(super) async fn start_regions(url1: &str, url2: &str) -> KResult<(Arc<KMS>, Arc<KMS>)> {
    drop(make_region_kms(url1, RegionRole::Follower).await?);
    drop(make_region_kms(url2, RegionRole::Follower).await?);
    wire_spock_bidirectional(url1, url2).await?;
    let kms_a = make_region_kms(url1, RegionRole::Leader).await?;
    let kms_b = make_region_kms(url2, RegionRole::Follower).await?;
    Ok((kms_a, kms_b))
}

async fn gcm_count(client: &Pg, uid: &str) -> KResult<i64> {
    Ok(client
        .query_one(
            "SELECT count FROM gcm_invocations WHERE object_id = $1",
            &[&uid],
        )
        .await
        .map_err(|e| server_err(format!("gcm_invocations count of {uid}: {e}")))?
        .get(0))
}

/// Asserts that a leader-only operation is refused on `follower`. The gate runs before the
/// issuer lookup, so the issuer does not need to exist.
async fn assert_leader_only_refused(label: &str, follower: &KMS, owner: &UserId) -> KResult<()> {
    match generate_crl(follower, "any-issuer", None, CrlRequester::User(owner)).await {
        Err(e) if e.to_string().contains("leader region") => Ok(()),
        Err(e) => Err(server_err(format!("{label}: unexpected error: {e}"))),
        Ok(_) => Err(server_err(format!(
            "{label}: follower generated a CRL without a leader"
        ))),
    }
}

#[ignore = "Orchestrated by `mise run test:db:pgedge` (requires the pgedge Docker Compose profile)."]
#[tokio::test]
async fn test_pgedge_partition_negative() -> KResult<()> {
    cosmian_logger::log_init(option_env!("RUST_LOG"));
    let (url1, url2) = pgedge_urls();

    let (kms_a, kms_b) = start_regions(&url1, &url2).await?;
    let c1 = pgedge_admin_client(&url1).await?;
    let c2 = pgedge_admin_client(&url2).await?;
    // Re-enable the links an earlier failed run may have left disabled.
    heal(&c1, &c2).await?;

    let owner = UserId::from(format!("mr-neg-{}", Uuid::new_v4()));
    let alice = UserId::from(format!("mr-neg-alice-{}", Uuid::new_v4()));
    let bob = UserId::from(format!("mr-neg-bob-{}", Uuid::new_v4()));

    // C1: the internal UID key is identical in both regions and survives a leader restart.
    let key_a = kms_a.internal_uid_key().await?.clone();
    let key_b = kms_b.internal_uid_key().await?.clone();
    assert!(
        openssl::memcmp::eq(&key_a, &key_b),
        "C1: follower must hold the leader's internal UID key"
    );
    drop(kms_a);
    let kms_a = make_region_kms(&url1, RegionRole::Leader).await?;
    assert!(
        openssl::memcmp::eq(&key_a, kms_a.internal_uid_key().await?),
        "C1: a re-instantiated leader must keep the internal UID key"
    );

    // A1 + A2 + A13: full partition, both regions keep serving, no cross-region read.
    partition(&c1, &c2, true).await?;
    let ka = aes_key(&kms_a, &owner).await?;
    let kb = aes_key(&kms_b, &owner).await?;
    let ct_a = ctx(
        "A1 encrypt a",
        encrypt(&kms_a, &owner, &ka, b"region-a").await,
    )?;
    let ct_b = ctx(
        "A1 encrypt b",
        encrypt(&kms_b, &owner, &kb, b"region-b").await,
    )?;
    assert_eq!(
        ctx("A1 decrypt a", decrypt(&kms_a, &owner, &ka, &ct_a).await)?,
        b"region-a"
    );
    assert_eq!(
        ctx("A1 decrypt b", decrypt(&kms_b, &owner, &kb, &ct_b).await)?,
        b"region-b"
    );
    assert_eq!(health(&kms_a).await?, "UP", "A1: health a");
    assert_eq!(health(&kms_b).await?, "UP", "A1: health b");
    assert!(
        get(&kms_b, &owner, &ka).await.is_err(),
        "A2: B must not see A's key during the partition"
    );
    assert!(
        get(&kms_a, &owner, &kb).await.is_err(),
        "A2: A must not see B's key during the partition"
    );
    assert_leader_only_refused("A13", &kms_b, &owner).await?;
    heal(&c1, &c2).await?;
    assert_eq!(
        ctx(
            "A2 decrypt a on b",
            decrypt(&kms_b, &owner, &ka, &ct_a).await
        )?,
        b"region-a"
    );
    assert_eq!(
        ctx(
            "A2 decrypt b on a",
            decrypt(&kms_a, &owner, &kb, &ct_b).await
        )?,
        b"region-b"
    );

    // A3: one-way partition (B→A down): A's writes reach B, B's do not reach A.
    set_spock_link(&c1, "sub_n1_n2", false).await?;
    let ka = aes_key(&kms_a, &owner).await?;
    let kb = aes_key(&kms_b, &owner).await?;
    sync_spock_one(&c1, &c2, "n1").await?;
    assert!(
        get(&kms_b, &owner, &ka).await.is_ok(),
        "A3: A->B link is up, B must see A's key"
    );
    assert!(
        get(&kms_a, &owner, &kb).await.is_err(),
        "A3: B->A link is down, A must not see B's key"
    );
    heal(&c1, &c2).await?;
    assert!(
        get(&kms_a, &owner, &kb).await.is_ok(),
        "A3: A must see B's key after the heal"
    );

    // A4: Revoke(KeyCompromise) in A vs Revoke + Destroy in B.
    let k = aes_key(&kms_a, &owner).await?;
    sync_spock_both(&c1, &c2).await?;
    partition(&c1, &c2, true).await?;
    ctx(
        "A4 revoke a",
        revoke(&kms_a, &owner, &k, RevocationReasonCode::KeyCompromise).await,
    )?;
    ctx(
        "A4 revoke b",
        revoke(&kms_b, &owner, &k, RevocationReasonCode::Unspecified).await,
    )?;
    ctx("A4 destroy b", destroy(&kms_b, &owner, &k).await)?;
    heal(&c1, &c2).await?;
    for (name, kms) in [("a", &kms_a), ("b", &kms_b)] {
        assert_eq!(
            state(kms, &k).await?,
            State::Destroyed_Compromised,
            "A4 state on {name}"
        );
        assert_encrypt_rejected(&format!("A4: encrypt rejected on {name}"), kms, &owner, &k)
            .await?;
    }

    // A5: Destroy in A while B still encrypts.
    let k = aes_key(&kms_a, &owner).await?;
    sync_spock_both(&c1, &c2).await?;
    partition(&c1, &c2, true).await?;
    ctx(
        "A5 revoke a",
        revoke(&kms_a, &owner, &k, RevocationReasonCode::Unspecified).await,
    )?;
    ctx("A5 destroy a", destroy(&kms_a, &owner, &k).await)?;
    ctx(
        "A5 encrypt on b during the partition",
        encrypt(&kms_b, &owner, &k, b"x").await,
    )?;
    heal(&c1, &c2).await?;
    for (name, kms) in [("a", &kms_a), ("b", &kms_b)] {
        assert_eq!(
            state(kms, &k).await?,
            State::Destroyed,
            "A5 state on {name}"
        );
        assert_encrypt_rejected(&format!("A5: encrypt rejected on {name}"), kms, &owner, &k)
            .await?;
    }

    // A6: concurrent grant (A) / revoke (B) of the same user on the same object.
    let k = aes_key(&kms_a, &owner).await?;
    grant(&kms_a, &owner, &k, &alice, vec![KmipOperation::Get]).await?;
    sync_spock_both(&c1, &c2).await?;
    partition(&c1, &c2, true).await?;
    revoke_access(&kms_b, &owner, &k, &alice, vec![KmipOperation::Get]).await?;
    grant(&kms_a, &owner, &k, &alice, vec![KmipOperation::Encrypt]).await?;
    heal(&c1, &c2).await?;
    assert_eq!(
        get(&kms_a, &alice, &k).await.is_ok(),
        get(&kms_b, &alice, &k).await.is_ok(),
        "A6: Get access must be identical in both regions"
    );
    assert_eq!(
        encrypt(&kms_a, &alice, &k, b"x").await.is_ok(),
        encrypt(&kms_b, &alice, &k, b"x").await.is_ok(),
        "A6: Encrypt access must be identical in both regions"
    );

    // A7: access revoked in A during the partition; B still allows until the heal.
    let k = aes_key(&kms_a, &owner).await?;
    grant(&kms_a, &owner, &k, &bob, vec![KmipOperation::Encrypt]).await?;
    sync_spock_both(&c1, &c2).await?;
    partition(&c1, &c2, true).await?;
    revoke_access(&kms_a, &owner, &k, &bob, vec![KmipOperation::Encrypt]).await?;
    assert!(
        encrypt(&kms_a, &bob, &k, b"x").await.is_err(),
        "A7: A must refuse bob after the revoke"
    );
    ctx("A7 lag window on b", encrypt(&kms_b, &bob, &k, b"x").await)?;
    heal(&c1, &c2).await?;
    for (name, kms) in [("a", &kms_a), ("b", &kms_b)] {
        assert_encrypt_rejected(&format!("A7: bob rejected on {name}"), kms, &bob, &k).await?;
    }

    // A8: concurrent SetAttribute on one object converges.
    let k = aes_key(&kms_a, &owner).await?;
    sync_spock_both(&c1, &c2).await?;
    partition(&c1, &c2, true).await?;
    for (kms, interval) in [(&kms_a, 3600), (&kms_b, 7200)] {
        ctx(
            "A8 set attribute",
            kms.set_attribute(
                SetAttribute {
                    unique_identifier: Some(uid_of(&k)),
                    new_attribute: Attribute::RotateInterval(interval),
                },
                &owner,
            )
            .await,
        )?;
    }
    heal(&c1, &c2).await?;
    let converged = assert_attribute_converges(
        "A8: rotate interval",
        [&kms_a, &kms_b],
        &owner,
        &k,
        |attributes| attributes.rotate_interval,
    )
    .await?;
    assert!(
        matches!(converged, Some(3600 | 7200)),
        "A8: unexpected converged value {converged:?}"
    );

    // A9: AES-GCM invocation counts add up (delta-apply): each region leases a 4096 block.
    let k = aes_key(&kms_a, &owner).await?;
    sync_spock_both(&c1, &c2).await?;
    partition(&c1, &c2, true).await?;
    ctx("A9 encrypt a", encrypt(&kms_a, &owner, &k, b"x").await)?;
    ctx("A9 encrypt b", encrypt(&kms_b, &owner, &k, b"x").await)?;
    heal(&c1, &c2).await?;
    assert_eq!(gcm_count(&c1, &k).await?, 8192, "A9: count on node 1");
    assert_eq!(gcm_count(&c2, &k).await?, 8192, "A9: count on node 2");

    // A10: Usage Limits consumed in both regions converge and stay exhausted.
    let mut create = aes_create()?;
    create.attributes.usage_limits = Some(UsageLimits {
        usage_limits_unit: UsageLimitsUnit::Object,
        usage_limits_count: Some(3),
        usage_limits_total: 3,
    });
    let k = create_key(&kms_a, &owner, create).await?;
    sync_spock_both(&c1, &c2).await?;
    partition(&c1, &c2, true).await?;
    for kms in [&kms_a, &kms_b] {
        for _ in 0..3 {
            // Each region spends its own copy of the budget (documented limitation).
            drop(encrypt(kms, &owner, &k, b"x").await);
        }
    }
    heal(&c1, &c2).await?;
    assert_attribute_converges(
        "A10: usage limits",
        [&kms_a, &kms_b],
        &owner,
        &k,
        |attributes| attributes.usage_limits.clone(),
    )
    .await?;
    for (name, kms) in [("a", &kms_a), ("b", &kms_b)] {
        assert_encrypt_rejected(
            &format!("A10: exhausted key rejected on {name}"),
            kms,
            &owner,
            &k,
        )
        .await?;
    }

    // A11: the leader revokes a certificate during the partition; the follower serves the stale
    // CRL until the heal.
    let (ca_id, ca_sk_id) = certify(
        &kms_a,
        &owner,
        "PGEdge Negative Root CA",
        None,
        None,
        CA_EXT,
    )
    .await?;
    let (leaf_id, _) = certify(
        &kms_a,
        &owner,
        "pgedge-negative-leaf",
        Some(&ca_id),
        Some(&ca_sk_id),
        LEAF_EXT,
    )
    .await?;
    sync_spock_both(&c1, &c2).await?;
    let crl_1 = generate_crl(&kms_a, &ca_id, None, CrlRequester::User(&owner))
        .await?
        .to_der()?;
    sync_spock_both(&c1, &c2).await?;
    partition(&c1, &c2, true).await?;
    revoke_cert(
        &kms_a,
        &owner,
        &leaf_id,
        RevocationReasonCode::KeyCompromise,
    )
    .await?;
    generate_crl(&kms_a, &ca_id, None, CrlRequester::User(&owner)).await?;
    clear_generated_crl_cache_for_tests().await;
    let (stale, _, _) = get_cached_crl(&ca_id, &kms_b)
        .await
        .ok_or_else(|| server_err("A11: follower has no CRL"))?;
    assert_eq!(stale, crl_1, "A11: follower must serve the stale CRL");
    heal(&c1, &c2).await?;
    // `Revoke` also refreshes the CRL in the background on the leader, so compare the property
    // (the revoked leaf is listed), not the exact bytes of one generation.
    let leaf_serial = cert_serial(&get_cert_der(&kms_a, &owner, &leaf_id).await);
    let (ca, follower, serial) = (&ca_id, &kms_b, &leaf_serial);
    eventually("A11: follower serves the new CRL", || async move {
        clear_generated_crl_cache_for_tests().await;
        get_cached_crl(ca, follower)
            .await
            .is_some_and(|(der, _, _)| revoked_serials(&der).contains(serial))
    })
    .await?;

    // A14 (#1904): two leaders publish CRLs during a partition, each missing the other's
    // revocation (a second leader, or a leader that restarted on a stale database). The `crls`
    // row is resolved by last-update-wins, so the converged CRL misses one revocation until the
    // leader's revocation check (`crl_revocation_check_minutes`) republishes it.
    let (ca_id, ca_sk_id) =
        certify(&kms_a, &owner, "PGEdge Two Leaders CA", None, None, CA_EXT).await?;
    let mut leaves = Vec::new();
    for name in ["pgedge-two-leaders-x", "pgedge-two-leaders-y"] {
        let (leaf_id, _) = certify(
            &kms_a,
            &owner,
            name,
            Some(&ca_id),
            Some(&ca_sk_id),
            LEAF_EXT,
        )
        .await?;
        let serial = cert_serial(&get_cert_der(&kms_a, &owner, &leaf_id).await);
        leaves.push((leaf_id, serial));
    }
    let [(leaf_x, serial_x), (leaf_y, serial_y)] = leaves.as_slice() else {
        return Err(server_err("A14: expected two leaves"));
    };
    generate_crl(&kms_a, &ca_id, None, CrlRequester::User(&owner)).await?;
    sync_spock_both(&c1, &c2).await?;
    let second_leader = make_region_kms(&url2, RegionRole::Leader).await?;

    partition(&c1, &c2, true).await?;
    revoke_cert(&kms_a, &owner, leaf_x, RevocationReasonCode::KeyCompromise).await?;
    generate_crl(&kms_a, &ca_id, None, CrlRequester::User(&owner)).await?;
    revoke_cert(
        &second_leader,
        &owner,
        leaf_y,
        RevocationReasonCode::KeyCompromise,
    )
    .await?;
    generate_crl(&second_leader, &ca_id, None, CrlRequester::User(&owner)).await?;
    heal(&c1, &c2).await?;

    let stored_crl = |kms: Arc<KMS>, issuer: String| async move {
        let crl: KResult<Option<Vec<u8>>> =
            Ok(kms.database.get_crl(&issuer).await?.map(|(der, _)| der));
        crl
    };
    let (ka, kb, ca) = (&kms_a, &kms_b, &ca_id);
    eventually("A14: both regions store the same CRL", || async move {
        let (a, b) = (
            stored_crl(ka.clone(), ca.clone()).await.ok().flatten(),
            stored_crl(kb.clone(), ca.clone()).await.ok().flatten(),
        );
        a.is_some() && a == b
    })
    .await?;
    let converged = stored_crl(kms_a.clone(), ca_id.clone())
        .await?
        .ok_or_else(|| server_err("A14: no stored CRL"))?;
    let listed = revoked_serials(&converged);
    assert!(
        !(listed.contains(serial_x) && listed.contains(serial_y)),
        "A14: precondition: the last-update-wins CRL misses one of the two revocations"
    );

    crate::cron::refresh_crls_with_changed_revocations(&kms_a).await;
    sync_spock_both(&c1, &c2).await?;
    for (name, kms) in [("a", &kms_a), ("b", &kms_b)] {
        let der = stored_crl(kms.clone(), ca_id.clone())
            .await?
            .ok_or_else(|| server_err(format!("A14: no stored CRL on {name}")))?;
        let listed = revoked_serials(&der);
        assert!(
            listed.contains(serial_x) && listed.contains(serial_y),
            "A14: after one revocation check, the CRL on {name} must list both revocations"
        );
    }
    drop(second_leader);

    // Leave the cluster wired and replicating.
    heal(&c1, &c2).await?;
    Ok(())
}

/// Asks `mr_pgedge_fault_controller` (MISE) to run one docker action on a pgEdge container and
/// waits for it; the test never calls docker itself.
struct RegionFaults {
    dir: PathBuf,
    next: u32,
}

impl RegionFaults {
    /// Fails (does not skip) without the controller: `0 passed` would not be a proof.
    fn from_env() -> KResult<Self> {
        let dir = std::env::var_os("KMS_MR_FAULT_DIR").ok_or_else(|| {
            server_err("KMS_MR_FAULT_DIR is not set: run `mise run test:db:pgedge`")
        })?;
        Ok(Self {
            dir: PathBuf::from(dir),
            next: 0,
        })
    }

    /// `action` is `stop`, `start`, `pause` or `unpause`; `container` is `pgedge1` or `pgedge2`.
    async fn inject(&mut self, action: &str, container: &str) -> KResult<()> {
        let n = self.next;
        self.next = n.saturating_add(1);
        let req = self.dir.join(format!("{n}.req"));
        let tmp = self.dir.join(format!("{n}.req.tmp"));
        std::fs::write(&tmp, format!("{action} {container}\n"))
            .and_then(|()| std::fs::rename(&tmp, &req))
            .map_err(|e| server_err(format!("fault request '{action} {container}': {e}")))?;
        let ack = self.dir.join(format!("{n}.ack"));
        let deadline = Instant::now() + Duration::from_secs(180);
        while !Path::new(&ack).exists() {
            if Instant::now() >= deadline {
                return Err(server_err(format!(
                    "fault '{action} {container}': no answer from the controller within 180s"
                )));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let content = std::fs::read_to_string(&ack)
            .map_err(|e| server_err(format!("fault '{action} {container}': {e}")))?;
        std::fs::remove_file(&ack)
            .map_err(|e| server_err(format!("remove {}: {e}", ack.display())))?;
        if content.trim() == "ok" {
            Ok(())
        } else {
            Err(server_err(format!(
                "fault '{action} {container}': {}",
                content.trim()
            )))
        }
    }
}

/// Poll `check` every 500 ms until it is true, for up to 60 s.
async fn eventually<F, Fut>(label: &str, check: F) -> KResult<()>
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if check().await {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(server_err(format!("{label}: timed out")));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[ignore = "Orchestrated by `mise run test:db:pgedge` (requires the pgedge Docker Compose profile)."]
#[tokio::test]
async fn test_pgedge_region_outage_negative() -> KResult<()> {
    cosmian_logger::log_init(option_env!("RUST_LOG"));
    let mut faults = RegionFaults::from_env()?;
    let (url1, url2) = pgedge_urls();

    let (kms_a, kms_b) = start_regions(&url1, &url2).await?;
    let mut c1 = pgedge_admin_client(&url1).await?;
    let mut c2 = pgedge_admin_client(&url2).await?;
    heal(&c1, &c2).await?;

    let owner = UserId::from(format!("mr-neg-{}", Uuid::new_v4()));
    let k0 = aes_key(&kms_b, &owner).await?;
    sync_spock_both(&c1, &c2).await?;

    // B1: region B database stopped. B fails fast and reports DOWN; A keeps serving.
    faults.inject("stop", "pgedge2").await?;
    let started = Instant::now();
    assert!(
        get(&kms_b, &owner, &k0).await.is_err(),
        "B1: KMIP call must fail while the database is stopped"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "B1: KMIP call took {:?} to fail",
        started.elapsed()
    );
    assert_eq!(health(&kms_b).await?, "DOWN", "B1: health b");
    assert_eq!(health(&kms_a).await?, "UP", "B1: health a");
    let k1 = aes_key(&kms_a, &owner).await?;
    ctx("B1 encrypt on a", encrypt(&kms_a, &owner, &k1, b"x").await)?;
    ctx("B1 get k0 on a", get(&kms_a, &owner, &k0).await)?;

    // B5: a region whose database is unreachable cannot start.
    match tokio::time::timeout(
        Duration::from_secs(30),
        make_region_kms(&url2, RegionRole::Follower),
    )
    .await
    {
        Ok(Err(_)) => {}
        Ok(Ok(_)) => return Err(server_err("B5: KMS started on a stopped database")),
        Err(_) => return Err(server_err("B5: KMS::instantiate hung past 30 s")),
    }

    // B2: restarted database. The same KMS recovers; replication catches up both ways.
    faults.inject("start", "pgedge2").await?;
    c2 = pgedge_admin_client(&url2).await?;
    wait_spock_replicating(&c1).await?;
    wait_spock_replicating(&c2).await?;
    let (b, o, k) = (&kms_b, &owner, &k1);
    eventually(
        "B2 recovery of b and replication of a's writes",
        || async move { get(b, o, k).await.is_ok() },
    )
    .await?;
    assert_eq!(health(&kms_b).await?, "UP", "B2: health b");
    let k2 = aes_key(&kms_b, &owner).await?;
    sync_spock_both(&c1, &c2).await?;
    ctx("B2 get k2 on a", get(&kms_a, &owner, &k2).await)?;

    // B3 + A13: leader-region database stopped. The follower keeps serving; leader-only
    // operations stay refused (no election).
    faults.inject("stop", "pgedge1").await?;
    let k3 = aes_key(&kms_b, &owner).await?;
    ctx("B3 encrypt on b", encrypt(&kms_b, &owner, &k3, b"x").await)?;
    assert_leader_only_refused("B3", &kms_b, &owner).await?;
    assert_eq!(health(&kms_a).await?, "DOWN", "B3: health a");
    faults.inject("start", "pgedge1").await?;
    c1 = pgedge_admin_client(&url1).await?;
    wait_spock_replicating(&c1).await?;
    wait_spock_replicating(&c2).await?;
    sync_spock_both(&c1, &c2).await?;
    let (a, k) = (&kms_a, &k3);
    eventually(
        "B3 recovery of a and replication of b's writes",
        || async move { get(a, o, k).await.is_ok() },
    )
    .await?;

    // B4: hung database (paused container): health reports DOWN and KMIP calls fail instead of
    // blocking, thanks to the pool timeouts.
    faults.inject("pause", "pgedge2").await?;
    let started = Instant::now();
    assert_eq!(health(&kms_b).await?, "DOWN", "B4: health b");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "B4: health took {:?}",
        started.elapsed()
    );
    match tokio::time::timeout(Duration::from_secs(20), get(&kms_b, &owner, &k0)).await {
        Ok(Err(_)) => {}
        Ok(Ok(())) => return Err(server_err("B4: KMIP call succeeded on a paused database")),
        Err(_) => return Err(server_err("B4: KMIP call blocked on a hung database")),
    }
    ctx("B4 get k0 on a", get(&kms_a, &owner, &k0).await)?;
    assert_eq!(health(&kms_a).await?, "UP", "B4: health a");
    faults.inject("unpause", "pgedge2").await?;
    c2 = pgedge_admin_client(&url2).await?;
    wait_spock_replicating(&c1).await?;
    wait_spock_replicating(&c2).await?;
    let k = &k0;
    eventually(
        "B4 recovery of b",
        || async move { get(b, o, k).await.is_ok() },
    )
    .await?;

    sync_spock_both(&c1, &c2).await?;
    Ok(())
}
