//! Leader-region claim: detects a second leader in a multi-region deployment.
//!
//! The KMS performs no election (see [`crate::config::RegionRole`]). To make a second leader
//! visible, a leader region that has a `region_id` writes the replicated `parameters` row
//! [`REGION_LEADER_PARAM`] = `<region-id>,<unix-seconds>` at startup and refreshes it while it
//! runs. A node that starts as leader refuses to start while the claim of *another* region is
//! younger than the configured TTL.
//!
//! The check is a read followed by a write on a database that replicates asynchronously, so it
//! narrows the window for two leaders rather than closing it: the refresh in the running leader
//! reports the conflict if the claims cross. Timestamps come from each region's own clock; keep
//! the clocks synchronised to a small fraction of the TTL.

use cosmian_logger::{debug, error, info};

use crate::{config::RegionRole, core::KMS, error::KmsError, result::KResult};

/// Name of the `parameters` row holding the leader claim.
pub(crate) const REGION_LEADER_PARAM: &str = "region_leader";

/// Longest accepted region identifier.
const MAX_REGION_ID_LENGTH: usize = 64;

/// Check that `region_id` can be stored in a claim: 1 to 64 characters among letters, digits,
/// `.`, `_` and `-` (the claim format uses `,` as separator).
///
/// # Errors
/// Fails when the identifier is empty, too long or contains another character.
pub(crate) fn validate_region_id(region_id: &str) -> KResult<()> {
    if region_id.is_empty()
        || region_id.len() > MAX_REGION_ID_LENGTH
        || !region_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(KmsError::InvalidRequest(format!(
            "invalid region_id `{region_id}`: use 1 to {MAX_REGION_ID_LENGTH} letters, digits, \
             `.`, `_` or `-`"
        )));
    }
    Ok(())
}

/// Accepted range of `region_leader_claim_ttl_minutes`, in minutes. `i64` because the clap
/// `value_parser!(u32).range(..)` of the flag takes an `i64` range.
pub(crate) const CLAIM_TTL_MINUTES_RANGE: std::ops::RangeInclusive<i64> = 1..=1440;

/// Check the claim TTL. The clap parser enforces the range for flags and environment variables
/// only; a TTL of 0 would make every foreign claim expired and turn the second-leader check off.
///
/// # Errors
/// Fails when `minutes` is outside 1 to 1440.
pub(crate) fn validate_claim_ttl_minutes(minutes: u32) -> KResult<()> {
    if CLAIM_TTL_MINUTES_RANGE.contains(&i64::from(minutes)) {
        return Ok(());
    }
    Err(KmsError::InvalidRequest(format!(
        "invalid region_leader_claim_ttl_minutes {minutes}: use a value from {} to {} minutes",
        CLAIM_TTL_MINUTES_RANGE.start(),
        CLAIM_TTL_MINUTES_RANGE.end()
    )))
}

/// A leader claim as stored in [`REGION_LEADER_PARAM`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct LeaderClaim {
    region_id: String,
    claimed_at: i64,
}

impl LeaderClaim {
    fn encode(&self) -> String {
        format!("{},{}", self.region_id, self.claimed_at)
    }

    fn decode(raw: &str) -> KResult<Self> {
        let malformed = || {
            KmsError::ServerError(format!(
                "the `{REGION_LEADER_PARAM}` parameter `{}` is malformed (expected \
                 `<region-id>,<unix-seconds>`); remove the row once the leader region is known",
                raw.chars().take(80).collect::<String>()
            ))
        };
        let (region_id, claimed_at) = raw.rsplit_once(',').ok_or_else(malformed)?;
        if validate_region_id(region_id).is_err() {
            return Err(malformed());
        }
        let Ok(claimed_at) = claimed_at.parse() else {
            return Err(malformed());
        };
        Ok(Self {
            region_id: region_id.to_owned(),
            claimed_at,
        })
    }
}

/// What the stored claim means for the region `own_region`.
#[derive(Debug, PartialEq, Eq)]
enum ClaimState {
    /// No claim, or a claim of this region: this region may (re)write its claim.
    Free,
    /// Another region claimed leadership `age_secs` ago, within the TTL.
    HeldByOther { region_id: String, age_secs: i64 },
    /// Another region's claim is older than the TTL: it is considered lost.
    Expired { region_id: String, age_secs: i64 },
}

/// Classify `existing` for `own_region` at `now` (unix seconds). A claim dated in the future
/// (clock skew) counts as just made, so that it blocks rather than expires early.
fn claim_state(
    existing: Option<&LeaderClaim>,
    own_region: &str,
    now: i64,
    ttl_secs: i64,
) -> ClaimState {
    let Some(claim) = existing.filter(|claim| claim.region_id != own_region) else {
        return ClaimState::Free;
    };
    let age_secs = now.saturating_sub(claim.claimed_at).max(0);
    let region_id = claim.region_id.clone();
    if age_secs < ttl_secs {
        ClaimState::HeldByOther {
            region_id,
            age_secs,
        }
    } else {
        ClaimState::Expired {
            region_id,
            age_secs,
        }
    }
}

impl KMS {
    /// The region identifier and claim TTL in seconds when this node must maintain a leader
    /// claim: a leader region with a `region_id`.
    fn leader_claim_settings(&self) -> Option<(&str, i64)> {
        if self.params.region_role != RegionRole::Leader {
            return None;
        }
        let region_id = self.params.region_id.as_deref()?;
        Some((
            region_id,
            i64::from(self.params.region_leader_claim_ttl_minutes) * 60,
        ))
    }

    /// Read the stored leader claim.
    async fn read_leader_claim(&self) -> KResult<Option<LeaderClaim>> {
        self.database
            .get_parameter(REGION_LEADER_PARAM)
            .await?
            .map(|raw| LeaderClaim::decode(&raw))
            .transpose()
    }

    /// Write this region's claim, dated now.
    async fn write_leader_claim(&self, region_id: &str) -> KResult<()> {
        let claim = LeaderClaim {
            region_id: region_id.to_owned(),
            claimed_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        };
        self.database
            .set_parameter(REGION_LEADER_PARAM, &claim.encode())
            .await?;
        Ok(())
    }

    /// Claim the leadership of this region at startup.
    ///
    /// Does nothing unless this node is a leader with a `region_id`.
    ///
    /// # Errors
    /// Fails, so that the server does not start, when another region holds a claim younger than
    /// the TTL or the claim cannot be read or written.
    pub(crate) async fn claim_region_leadership(&self) -> KResult<()> {
        let Some((region_id, ttl_secs)) = self.leader_claim_settings() else {
            return Ok(());
        };
        let existing = self.read_leader_claim().await?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        match claim_state(existing.as_ref(), region_id, now, ttl_secs) {
            ClaimState::HeldByOther {
                region_id: holder,
                age_secs,
            } => {
                let message = format!(
                    "refusing to start region `{region_id}` as leader: region `{holder}` claimed \
                     the leadership {age_secs}s ago and the claim stays valid for {ttl_secs}s. \
                     Never run two leader regions: stop the other leader and wait for its claim \
                     to expire, or fence it and promote with `promote_region.sh`"
                );
                Err(KmsError::ServerError(message))
            }
            ClaimState::Expired {
                region_id: holder,
                age_secs,
            } => {
                info!(
                    "[region-leader] the claim of region `{holder}` is {age_secs}s old and \
                     expired: region `{region_id}` takes the leadership"
                );
                self.write_leader_claim(region_id).await
            }
            ClaimState::Free => self.write_leader_claim(region_id).await,
        }
    }

    /// Refresh this region's claim while it runs, and report another region's fresh claim.
    ///
    /// A conflicting claim is logged and left untouched: the operator must fence one of the
    /// two leaders. Failures are logged; the next tick retries.
    pub(crate) async fn refresh_region_leader_claim(&self) {
        let Some((region_id, ttl_secs)) = self.leader_claim_settings() else {
            return;
        };
        let result = async {
            let existing = self.read_leader_claim().await?;
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            if let ClaimState::HeldByOther {
                region_id: holder,
                age_secs,
            } = claim_state(existing.as_ref(), region_id, now, ttl_secs)
            {
                error!(
                    "[region-leader] two leaders: region `{holder}` claimed the leadership \
                     {age_secs}s ago while this region `{region_id}` is leader. Stop and fence \
                     one of the two regions"
                );
                return Ok(());
            }
            self.write_leader_claim(region_id).await?;
            debug!("[region-leader] claim of region `{region_id}` refreshed");
            KResult::Ok(())
        }
        .await;
        if let Err(e) = result {
            error!("[region-leader] failed to refresh the claim of region `{region_id}`: {e}");
        }
    }

    /// How often the running leader refreshes its claim, in seconds: three refreshes per TTL.
    pub(crate) fn region_leader_refresh_interval_secs(&self) -> u64 {
        (u64::from(self.params.region_leader_claim_ttl_minutes) * 60 / 3).max(1)
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests assert with assert!/assert_eq!"
)]
mod tests {
    use super::*;
    use crate::{
        config::ClapConfig,
        tests::test_utils::{https_clap_config, test_kms_with_config},
    };

    const TTL: i64 = 300;

    fn claim(region_id: &str, claimed_at: i64) -> LeaderClaim {
        LeaderClaim {
            region_id: region_id.to_owned(),
            claimed_at,
        }
    }

    #[test]
    fn region_id_validation() {
        for valid in [
            "eu-west-1",
            "a",
            "R2.dc_1",
            &"x".repeat(MAX_REGION_ID_LENGTH),
        ] {
            assert!(
                validate_region_id(valid).is_ok(),
                "{valid} must be accepted"
            );
        }
        for invalid in [
            "",
            "a,b",
            "a b",
            "région",
            "a\0b",
            "a\nb",
            &"x".repeat(MAX_REGION_ID_LENGTH + 1),
        ] {
            assert!(
                validate_region_id(invalid).is_err(),
                "{invalid:?} must be rejected"
            );
        }
    }

    #[test]
    fn claim_round_trip_and_malformed_values() {
        let c = claim("eu-1", 1_700_000_000);
        assert_eq!(LeaderClaim::decode(&c.encode()).expect("round trip"), c);
        for malformed in [
            "", "eu-1", "eu-1,", ",12", "eu-1,abc", "eu 1,12", "eu-1,1,2", "a,b,5",
        ] {
            // `a,b,5` splits at the last comma: `a,b` is not a valid region id
            assert!(
                LeaderClaim::decode(malformed).is_err(),
                "{malformed:?} must be rejected"
            );
        }
        // a negative timestamp is well-formed: the age is clamped, never trusted
        LeaderClaim::decode("eu-1,-5").expect("negative timestamp is well-formed");
    }

    #[test]
    fn claim_state_rules() {
        let now = 10_000;
        assert_eq!(claim_state(None, "r1", now, TTL), ClaimState::Free);
        assert_eq!(
            claim_state(Some(&claim("r1", now - 10 * TTL)), "r1", now, TTL),
            ClaimState::Free,
            "an own claim never blocks, however old"
        );
        assert_eq!(
            claim_state(Some(&claim("r2", now - 1)), "r1", now, TTL),
            ClaimState::HeldByOther {
                region_id: "r2".to_owned(),
                age_secs: 1
            }
        );
        assert!(matches!(
            claim_state(Some(&claim("r2", now - TTL + 1)), "r1", now, TTL),
            ClaimState::HeldByOther { .. }
        ));
        // boundary: exactly the TTL old is expired
        assert!(matches!(
            claim_state(Some(&claim("r2", now - TTL)), "r1", now, TTL),
            ClaimState::Expired { .. }
        ));
        // a claim from the future blocks, with age 0
        assert_eq!(
            claim_state(Some(&claim("r2", now + 3600)), "r1", now, TTL),
            ClaimState::HeldByOther {
                region_id: "r2".to_owned(),
                age_secs: 0
            }
        );
        // extreme timestamps do not overflow
        assert!(matches!(
            claim_state(Some(&claim("r2", i64::MIN)), "r1", i64::MAX, TTL),
            ClaimState::Expired { .. }
        ));
    }

    fn region_config(path: &std::path::Path, region_id: &str) -> ClapConfig {
        let mut conf = https_clap_config();
        conf.db.sqlite_path = path.to_path_buf();
        conf.region_id = Some(region_id.to_owned());
        conf
    }

    async fn stored_claim(kms: &KMS) -> Option<String> {
        kms.database
            .get_parameter(REGION_LEADER_PARAM)
            .await
            .expect("read claim")
    }

    /// A leader writes its claim, restarts over its own claim, and a leader of another region is
    /// refused while the claim is fresh, accepted once it expired, and a node without a
    /// `region_id` is not fenced.
    #[tokio::test]
    async fn second_leader_is_refused_at_startup() -> KResult<()> {
        let dir = tempfile::TempDir::new()?;
        let path = dir.path().join("kms.sqlite");

        let first = test_kms_with_config(region_config(&path, "region-a")).await?;
        let stored = stored_claim(&first)
            .await
            .expect("claim written at startup");
        assert!(stored.starts_with("region-a,"), "{stored}");

        // same region restarting
        test_kms_with_config(region_config(&path, "region-a")).await?;

        // another region: refused, claim untouched
        let err = test_kms_with_config(region_config(&path, "region-b"))
            .await
            .map(|_| ())
            .expect_err("a second leader must be refused");
        assert!(err.to_string().contains("region `region-a`"), "{err}");
        assert!(
            stored_claim(&first)
                .await
                .is_some_and(|c| c.starts_with("region-a,"))
        );

        // no region_id: not fenced, claim untouched
        let mut unfenced = region_config(&path, "ignored");
        unfenced.region_id = None;
        test_kms_with_config(unfenced).await?;
        assert!(
            stored_claim(&first)
                .await
                .is_some_and(|c| c.starts_with("region-a,"))
        );

        // the claim of region-a expires: region-b may take over
        first
            .database
            .set_parameter(REGION_LEADER_PARAM, "region-a,1")
            .await?;
        let second = test_kms_with_config(region_config(&path, "region-b")).await?;
        assert!(
            stored_claim(&second)
                .await
                .is_some_and(|c| c.starts_with("region-b,"))
        );
        Ok(())
    }

    /// A malformed claim blocks the start of any leader and names the remedy.
    #[tokio::test]
    async fn malformed_claim_fails_closed() -> KResult<()> {
        let dir = tempfile::TempDir::new()?;
        let path = dir.path().join("kms.sqlite");
        let first = test_kms_with_config(region_config(&path, "region-a")).await?;
        first
            .database
            .set_parameter(REGION_LEADER_PARAM, "garbage")
            .await?;
        let err = test_kms_with_config(region_config(&path, "region-a"))
            .await
            .map(|_| ())
            .expect_err("a malformed claim must stop the start");
        assert!(err.to_string().contains("malformed"), "{err}");
        Ok(())
    }

    /// The running leader refreshes its own claim and never overwrites another region's.
    #[tokio::test]
    async fn refresh_keeps_own_claim_fresh_and_respects_foreign_claim() -> KResult<()> {
        let dir = tempfile::TempDir::new()?;
        let path = dir.path().join("kms.sqlite");
        let leader = test_kms_with_config(region_config(&path, "region-a")).await?;

        leader
            .database
            .set_parameter(REGION_LEADER_PARAM, "region-a,1")
            .await?;
        leader.refresh_region_leader_claim().await;
        let refreshed = LeaderClaim::decode(&stored_claim(&leader).await.expect("claim"))?;
        assert_eq!(refreshed.region_id, "region-a");
        assert!(refreshed.claimed_at > 1);

        let foreign = LeaderClaim {
            region_id: "region-b".to_owned(),
            claimed_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        }
        .encode();
        leader
            .database
            .set_parameter(REGION_LEADER_PARAM, &foreign)
            .await?;
        leader.refresh_region_leader_claim().await;
        assert_eq!(
            stored_claim(&leader).await.as_deref(),
            Some(foreign.as_str())
        );
        Ok(())
    }

    /// An invalid `region_id` is rejected when the server parameters are built, a valid one kept.
    #[test]
    fn server_params_validate_region_id() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("kms.sqlite");
        let params = crate::config::ServerParams::try_from(region_config(&path, "eu-west-1"))
            .expect("valid region_id");
        assert_eq!(params.region_id.as_deref(), Some("eu-west-1"));
        crate::config::ServerParams::try_from(region_config(&path, "a,b"))
            .expect_err("invalid region_id");
        for minutes in [0, 1441] {
            let mut config = region_config(&path, "eu-west-1");
            config.region_leader_claim_ttl_minutes = minutes;
            crate::config::ServerParams::try_from(config)
                .expect_err("a TTL outside 1..=1440 would disable the second-leader check");
        }
    }

    /// The TTL accepts exactly `1..=1440` minutes: a larger value would never expire a dead claim.
    #[test]
    fn claim_ttl_validation_bounds() {
        for minutes in [1, 5, 1440] {
            validate_claim_ttl_minutes(minutes).expect("TTL inside 1..=1440");
        }
        for minutes in [0, 1441, u32::MAX] {
            validate_claim_ttl_minutes(minutes).expect_err("TTL outside 1..=1440");
        }
    }

    /// A follower never writes or reads a claim, even with a `region_id`.
    #[tokio::test]
    async fn follower_does_not_claim() -> KResult<()> {
        let dir = tempfile::TempDir::new()?;
        let path = dir.path().join("kms.sqlite");
        let follower =
            crate::tests::test_utils::test_kms_follower(region_config(&path, "region-b")).await?;
        follower.refresh_region_leader_claim().await;
        assert!(stored_claim(&follower).await.is_none());
        Ok(())
    }
}
