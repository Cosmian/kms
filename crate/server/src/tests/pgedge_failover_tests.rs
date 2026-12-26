//! Live leader-region failover drill against real pgEdge/Spock-replicated `PostgreSQL`.
//!
//! Orchestrated by `mise run test:db:pgedge`; requires the `pgedge-1`/`pgedge-2` Docker Compose
//! services. It plays the runbook of `high_availability_mode.md` ("If the leader region is
//! lost"): region A leads, region A is lost, a second leader is refused while the claim is
//! fresh, `promote_region.sh` promotes region B once the claim expired, and region B then
//! generates CRLs. The measured recovery time is printed as `FAILOVER_DRILL_RTO`.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::process::Command;

use crate::{
    config::{ClapConfig, MainDBConfig, RegionRole},
    core::{
        KMS,
        operations::generate_crl::{CrlRequester, generate_crl},
    },
    middlewares::UserId,
    result::KResult,
    tests::{
        crl_tests::{CA_EXT, certify, revoked_serials},
        pgedge_crl_tests::wait_for_object_replication,
        test_utils::{test_kms_with_config, wire_spock_bidirectional},
    },
};

const PUBLIC_URL: &str = "https://kms.example.com";
const REGION_A: &str = "region-a";
const REGION_B: &str = "region-b";
const SQL_CMD_REGION_B: &str =
    "docker exec -i -e PGPASSWORD=kms pgedge2 psql -U kms -d kms -X -A -t -q";
/// Region A's server is dropped, so nothing listens there: a refused connection is the fence proof.
const OLD_LEADER_URL: &str = "http://127.0.0.1:1";

/// Copy the complete PostgreSQL server fixture of `test_data` to `target` and return its content.
fn copy_config_fixture(target: &Path) -> std::io::Result<String> {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test_configs/server/db/postgres.toml");
    std::fs::copy(fixture, target)?;
    std::fs::read_to_string(target)
}

fn promote_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.mise/scripts/ops/promote_region.sh")
}

async fn make_region(
    pg_url: &str,
    role: RegionRole,
    region_id: &str,
    clear_database: bool,
) -> KResult<Arc<KMS>> {
    let config = ClapConfig {
        db: MainDBConfig {
            database_type: Some("postgresql".to_owned()),
            database_url: Some(pg_url.to_owned()),
            sqlite_path: PathBuf::new(),
            clear_database,
            ..Default::default()
        },
        region_role: role,
        region_id: Some(region_id.to_owned()),
        region_leader_claim_ttl_minutes: 1,
        kms_public_url: Some(PUBLIC_URL.to_owned()),
        ..Default::default()
    };
    test_kms_with_config(config).await
}

/// Run `promote_region.sh` for region B against the pgEdge 2 container.
async fn run_promote(config: &Path, extra: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("bash")
        .arg(promote_script())
        .args([
            "--region-id",
            REGION_B,
            "--claim-ttl-minutes",
            "1",
            "--old-leader-url",
            OLD_LEADER_URL,
            "--config",
        ])
        .arg(config)
        .args(extra)
        .env("KMS_PROMOTE_SQL_CMD", SQL_CMD_REGION_B)
        .output()
        .await
}

/// Run the script with a SQL command that always fails, so that no test touches a database.
#[cfg(unix)]
async fn run_bare(args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("bash")
        .arg(promote_script())
        .args(args)
        .env("KMS_PROMOTE_SQL_CMD", "false")
        .output()
        .await
}

/// Poll until region B sees region A's claim row.
async fn wait_for_claim_replication(kms_b: &KMS) -> KResult<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if kms_b
            .database
            .get_parameter("region_leader")
            .await?
            .is_some_and(|claim| claim.starts_with(REGION_A))
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(crate::error::KmsError::ServerError(
                "timed out waiting for the leader claim to replicate".to_owned(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[ignore = "Orchestrated by `mise run test:db:pgedge` (requires the pgedge Docker Compose profile)."]
#[tokio::test]
async fn test_pgedge_leader_region_failover_drill() -> KResult<()> {
    cosmian_logger::log_init(option_env!("RUST_LOG"));

    let url1 = std::env::var("KMS_PGEDGE_1_URL")
        .unwrap_or_else(|_| "postgresql://kms:kms@127.0.0.1:6432/kms".to_owned());
    let url2 = std::env::var("KMS_PGEDGE_2_URL")
        .unwrap_or_else(|_| "postgresql://kms:kms@127.0.0.1:6433/kms".to_owned());

    // Region A leads, region B follows.
    let kms_a = make_region(&url1, RegionRole::Leader, REGION_A, true).await?;
    let kms_b = make_region(&url2, RegionRole::Follower, REGION_B, true).await?;
    wire_spock_bidirectional(&url1, &url2).await?;
    // The startup claim predates the replication wiring, and Spock skips an UPDATE of a row the
    // other region never received: drop the row so the leader's refresh re-inserts and sends it.
    let cleared = Command::new("docker")
        .args([
            "exec",
            "-e",
            "PGPASSWORD=kms",
            "pgedge1",
            "psql",
            "-U",
            "kms",
            "-d",
            "kms",
            "-X",
            "-c",
            "DELETE FROM parameters WHERE name = 'region_leader'",
        ])
        .output()
        .await?;
    assert!(
        cleared.status.success(),
        "clearing the unreplicated claim failed: {}",
        String::from_utf8_lossy(&cleared.stderr)
    );
    kms_a.refresh_region_leader_claim().await;
    wait_for_claim_replication(&kms_b).await?;

    let owner = UserId::from("pgedge_failover_drill_user");
    let (ca_id, _ca_sk_id) =
        certify(&kms_a, &owner, "Failover Drill Root CA", None, None, CA_EXT).await?;
    generate_crl(&kms_a, &ca_id, None, CrlRequester::User(&owner)).await?;
    wait_for_object_replication(&kms_b, &owner, &ca_id).await?;

    // Region A is lost: it stops running, so its claim is no longer refreshed.
    let lost_at = Instant::now();
    drop(kms_a);

    // A second leader is refused while the claim is fresh (acceptance criterion).
    let Err(refused) = make_region(&url2, RegionRole::Leader, REGION_B, false).await else {
        panic!("a second leader must be refused while the first leader's claim is fresh");
    };
    assert!(
        refused.to_string().contains("refusing to start"),
        "unexpected refusal: {refused}"
    );

    // The runbook script does not promote while the claim is fresh and the operator did not force it.
    let dir = tempfile::TempDir::new()?;
    let config = dir.path().join("kms.toml");
    let original = copy_config_fixture(&config)?;
    let early = run_promote(&config, &["--timeout", "3"]).await?;
    assert!(
        !early.status.success(),
        "promotion must wait for the claim to expire:\n{}",
        String::from_utf8_lossy(&early.stdout)
    );
    assert_eq!(std::fs::read_to_string(&config)?, original);

    // Promote region B: the script waits for the claim of region A to expire, then switches the role.
    let promoted = run_promote(&config, &[]).await?;
    let stdout = String::from_utf8_lossy(&promoted.stdout);
    assert!(
        promoted.status.success() && stdout.contains("PROMOTE_REGION_OK"),
        "promotion failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&promoted.stderr)
    );
    let promoted_config = std::fs::read_to_string(&config)?;
    assert!(promoted_config.starts_with(&format!(
        "region_role = \"leader\"\nregion_id = \"{REGION_B}\"\n"
    )));
    assert!(promoted_config.ends_with(&original));

    // Region B restarts as the leader (the claim expired) and generates CRLs.
    let kms_b_leader = make_region(&url2, RegionRole::Leader, REGION_B, false).await?;
    let crl = generate_crl(&kms_b_leader, &ca_id, None, CrlRequester::User(&owner))
        .await?
        .to_der()?;
    assert!(
        revoked_serials(&crl).is_empty(),
        "the promoted leader must generate a valid, empty CRL"
    );
    println!("FAILOVER_DRILL_RTO {}s", lost_at.elapsed().as_secs());

    // The old region, restarting after the failover, is refused in turn.
    let kms_a_back = make_region(&url1, RegionRole::Leader, REGION_A, false).await;
    let Err(refused) = kms_a_back else {
        panic!("the former leader must be refused once region B holds a fresh claim");
    };
    assert!(
        refused.to_string().contains("refusing to start"),
        "unexpected refusal: {refused}"
    );
    Ok(())
}

/// A forced promotion rewrites the role, keeps a backup and flushes the file; no database is involved.
#[cfg(unix)]
#[tokio::test]
async fn promote_region_script_writes_leader_role_and_flushes() -> KResult<()> {
    let dir = tempfile::TempDir::new()?;
    let config = dir.path().join("kms.toml");
    let original = copy_config_fixture(&config)?;
    let config_str = config.to_str().unwrap_or_default().to_owned();
    let out = Command::new("bash")
        .arg(promote_script())
        .args(["--region-id", REGION_B, "--config", &config_str, "--force"])
        .env("KMS_PROMOTE_SQL_CMD", "cat")
        .output()
        .await?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("flushed to disk"), "{stdout}");
    let promoted = std::fs::read_to_string(&config)?;
    assert!(
        promoted.starts_with("region_role = \"leader\"\nregion_id = \"region-b\"\n"),
        "{promoted}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("kms.toml.bak"))?,
        original,
        "the previous configuration must be kept"
    );
    Ok(())
}

/// The script validates its arguments before touching the database or the configuration file.
#[cfg(unix)]
#[tokio::test]
async fn promote_region_script_rejects_bad_arguments() -> KResult<()> {
    let dir = tempfile::TempDir::new()?;
    let config = dir.path().join("kms.toml");
    let original = copy_config_fixture(&config)?;
    let config_str = config.to_str().unwrap_or_default().to_owned();
    for bad_region in ["", "a,b", "a b", "a\nb", &"x".repeat(65)] {
        let out = run_bare(&["--region-id", bad_region, "--config", &config_str]).await?;
        assert!(!out.status.success(), "{bad_region:?} must be rejected");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--region-id"),
            "{bad_region:?} must be rejected for its region id"
        );
    }
    let out = run_bare(&["--region-id", "r", "--config", "/nonexistent/kms.toml"]).await?;
    assert!(!out.status.success());
    let out = run_bare(&["--region-id", "r"]).await?;
    assert!(!out.status.success());
    // No fence proof: neither --old-leader-url nor --force.
    let out = run_bare(&["--region-id", "r", "--config", &config_str]).await?;
    assert!(
        !out.status.success(),
        "a promotion without fence proof must be refused"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--old-leader-url is required"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for bad_ttl in ["0", "1441", "99999", "abc", "-1"] {
        let out = run_bare(&[
            "--region-id",
            "r",
            "--config",
            &config_str,
            "--claim-ttl-minutes",
            bad_ttl,
        ])
        .await?;
        assert!(!out.status.success(), "TTL {bad_ttl:?} must be rejected");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("--claim-ttl-minutes must be"),
            "TTL {bad_ttl:?} must be rejected for its value"
        );
    }
    assert_eq!(
        std::fs::read_to_string(&config)?,
        original,
        "the configuration must stay untouched"
    );
    Ok(())
}
