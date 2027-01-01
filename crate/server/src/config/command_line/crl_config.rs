// Field names intentionally share a `crl_` prefix for disambiguation in
// flat CLI / env-var / TOML namespaces.

use clap::Args;
use serde::{Deserialize, Serialize};

/// Configuration for X.509 CRL (Certificate Revocation List) lifecycle management.
///
/// These settings control how the KMS generates, caches, and automatically refreshes
/// CRLs for CA certificates it manages.  The default values are appropriate for
/// enterprise PKI scenarios; adjust them to match the CA's revocation policy.
///
/// In `kms.toml`, these keys are at the top level:
/// ```toml
/// crl_default_validity_days = 7
/// crl_refresh_check_hours   = 1
/// crl_refresh_overlap_hours = 24
/// # crl_revocation_check_minutes = 5   # unset: 5 with region_id or on a follower, 0 otherwise
/// ```
#[derive(Args, Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct CrlConfig {
    /// Default CRL validity period in days for CA certificates managed by this server.
    ///
    /// When a CRL is generated without an explicit validity override (e.g., via
    /// `GET /certificates/{id}/crl?validity_days=N`), this value is used.
    ///
    /// This value is in whole days (minimum 1 day / 24 h); enterprise PKIs commonly
    /// use 7–28 days. Avoid the practical minimum of 1 day unless
    /// `crl_refresh_overlap_hours` is also lowered below 24: a 1-day CRL satisfies
    /// the default 24-hour refresh-overlap condition immediately after creation,
    /// causing the hourly scheduler to continuously re-sign it.
    ///
    /// Valid range: 1–365 when set via the CLI flag.
    /// Default: 7.
    ///
    /// This range is enforced by clap's argument parser only; it is not
    /// currently re-validated when the value comes from a TOML config file, so
    /// a value outside 1–365 in `kms.toml` is silently accepted.
    #[clap(
        long,
        default_value = "7",
        value_parser = clap::value_parser!(u32).range(1..=365),
        verbatim_doc_comment
    )]
    pub crl_default_validity_days: u32,

    /// How often (in hours) the background CRL refresh scheduler wakes up to
    /// check whether any stored CRL needs to be regenerated.
    ///
    /// Set to 0 to disable the background scheduler entirely.
    /// When disabled, CRLs are only refreshed on certificate revocation events.
    ///
    /// The scheduler is only spawned when `kms_public_url` is ALSO configured
    /// (the CDP endpoint must be active); with `kms_public_url` unset, this
    /// setting has no effect and CRLs are only refreshed on revocation events,
    /// which can allow an expired CRL to be served in the meantime.
    ///
    /// Default: 1 (wake up hourly).
    #[clap(long, default_value = "1", verbatim_doc_comment)]
    pub crl_refresh_check_hours: u32,

    /// CRL overlap window in hours.
    ///
    /// The background scheduler regenerates a CRL when its `nextUpdate` timestamp
    /// is within this many hours of the current time.  This prevents relying parties
    /// from seeing an expired CRL during the window between expiry and the next
    /// revocation-triggered regeneration.
    ///
    /// Analogy: EJBCA "CRL Overlap Time" (default 10 % of validity); AWS PCA uses
    /// a 1-day overlap by default.
    ///
    /// Default: 24 (regenerate 24 hours before expiry).
    #[clap(long, default_value = "24", verbatim_doc_comment)]
    pub crl_refresh_overlap_hours: u32,

    /// How often (in minutes) the background CRL scheduler checks, between two
    /// `crl_refresh_check_hours` runs, that every stored CRL lists exactly the
    /// certificates revoked in the database, and regenerates one that does not.
    ///
    /// This bounds how long a CRL can miss a revocation that reached this node by
    /// replication: a revocation served by a follower region, or a CRL published by a
    /// leader that restarted before its database caught up. Each check reads the
    /// revoked certificates of every issuer that has a stored CRL.
    ///
    /// When non-zero, the scheduler also skips its run at startup: its first run
    /// comes one check period later, so that a node does not regenerate CRLs from a
    /// database that has not caught up with replication yet. A value above
    /// `crl_refresh_check_hours` is capped at it.
    ///
    /// 0 disables both: the scheduler then runs at startup and every
    /// `crl_refresh_check_hours` only.
    /// Has no effect when the scheduler itself is disabled (see
    /// `crl_refresh_check_hours`) or on a `follower` region.
    ///
    /// Valid range: 0–1440 when set via the CLI flag.
    /// Default when unset: 5 when `region_id` is set or on a `follower` region (ready if
    /// it is promoted), 0 otherwise, so a single-region server keeps its startup run and
    /// hourly schedule. The check runs on the leader only: a multi-region leader without
    /// `region_id` gets 0 and must set the value explicitly.
    #[clap(
        long,
        value_parser = clap::value_parser!(u32).range(0..=1440),
        verbatim_doc_comment
    )]
    pub crl_revocation_check_minutes: Option<u32>,
}

impl Default for CrlConfig {
    fn default() -> Self {
        Self {
            crl_default_validity_days: 7,
            crl_refresh_check_hours: 1,
            crl_refresh_overlap_hours: 24,
            crl_revocation_check_minutes: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::{Parser, error::ErrorKind};

    use super::CrlConfig;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        crl: CrlConfig,
    }

    fn parse_minutes(value: &str) -> Result<Option<u32>, clap::Error> {
        Cli::try_parse_from(["kms", "--crl-revocation-check-minutes", value])
            .map(|cli| cli.crl.crl_revocation_check_minutes)
    }

    /// The flag accepts 0 (check disabled) through 1440. Absent from the CLI and from TOML it
    /// stays unset: `ServerParams` then picks 5 or 0 from the region settings.
    #[test]
    fn crl_revocation_check_minutes_bounds_and_default() {
        assert_eq!(parse_minutes("0").expect("0 disables the check"), Some(0));
        assert_eq!(parse_minutes("1").expect("lower non-zero"), Some(1));
        assert_eq!(parse_minutes("1440").expect("upper bound"), Some(1440));
        let cli = Cli::try_parse_from(["kms"]).expect("no flag");
        assert_eq!(cli.crl.crl_revocation_check_minutes, None);
        let toml_config: CrlConfig =
            toml::from_str("crl_refresh_check_hours = 2\n").expect("key absent from TOML");
        assert_eq!(toml_config.crl_revocation_check_minutes, None);
        let toml_config: CrlConfig =
            toml::from_str("crl_revocation_check_minutes = 0\n").expect("explicit 0 in TOML");
        assert_eq!(toml_config.crl_revocation_check_minutes, Some(0));
    }

    /// Out-of-range, empty and non-numeric values are rejected by the CLI parser; a negative
    /// value is read as an unknown flag.
    #[test]
    fn crl_revocation_check_minutes_rejects_invalid_values() {
        for value in ["1441", "", "five"] {
            let error = parse_minutes(value).expect_err(value);
            assert_eq!(error.kind(), ErrorKind::ValueValidation, "{value:?}");
        }
        let error = parse_minutes("-1").expect_err("-1");
        assert_eq!(error.kind(), ErrorKind::UnknownArgument);
    }
}
