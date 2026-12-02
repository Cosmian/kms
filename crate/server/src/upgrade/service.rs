//! systemd unit control and post-upgrade health probing.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::cmd::{capture, command, run};
use crate::{kms_bail, result::KResult};

pub(super) const UNIT: &str = "cosmian_kms.service";

/// The restored state is the one the old binary already served: no migration runs.
pub(super) const ROLLBACK_HEALTH_TIMEOUT: Duration = Duration::from_secs(120);

/// Enablement and activity of the unit, recorded before the upgrade so that rollback and success
/// both leave the service in its original state.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct UnitState {
    pub enabled: bool,
    pub active: bool,
}

pub(super) async fn unit_state() -> KResult<UnitState> {
    // `is-enabled` exits non-zero for disabled units: only its output matters.
    let enabled = command("systemctl", ["is-enabled", UNIT])
        .output()
        .await?
        .stdout;
    let active = command("systemctl", ["is-active", "--quiet", UNIT])
        .status()
        .await?
        .success();
    Ok(UnitState {
        enabled: String::from_utf8_lossy(&enabled).trim() == "enabled",
        active,
    })
}

pub(super) async fn unit_property(name: &str) -> KResult<String> {
    let property = format!("--property={name}");
    let out = capture(
        &mut command("systemctl", ["show", UNIT, property.as_str(), "--value"]),
        "systemctl show",
    )
    .await?;
    Ok(out.trim().to_owned())
}

pub(super) async fn systemctl(args: &[&str]) -> KResult<()> {
    run(
        &mut command("systemctl", args),
        &format!("systemctl {}", args.join(" ")),
    )
    .await
}

/// Base URL used to probe the local server, from its configured listener.
pub(super) fn probe_base_url(hostname: &str, port: u16, tls: bool) -> String {
    let host = match hostname {
        "" | "0.0.0.0" => "127.0.0.1".to_owned(),
        "::" | "[::]" => "[::1]".to_owned(),
        h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
        h => h.to_owned(),
    };
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://{host}:{port}")
}

async fn is_healthy(
    client: &reqwest::Client,
    base_url: &str,
    expected_version: &str,
) -> reqwest::Result<bool> {
    // The body is a JSON string such as "5.31.0 (FIPS)".
    let version: String = client
        .get(format!("{base_url}/version"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if version.split_whitespace().next() != Some(expected_version) {
        return Ok(false);
    }
    Ok(client
        .get(format!("{base_url}/health"))
        .send()
        .await?
        .status()
        == reqwest::StatusCode::OK)
}

/// Wait until the server answers `/version` with `expected_version` and `/health` with 200.
///
/// Fails early when the unit enters the failed state or restarts. `timeout == 0` fails without
/// polling.
pub(super) async fn wait_healthy(
    base_url: &str,
    expected_version: &str,
    timeout: Duration,
) -> KResult<()> {
    // The local probe sends no credentials and reads only the public /version and /health
    // endpoints. The HTTP listener uses SslVerifyMode::PEER, so no client certificate is needed.
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()?;
    let restarts = unit_property("NRestarts").await?;
    let start = Instant::now();
    loop {
        if start.elapsed() >= timeout {
            kms_bail!(
                "KMS {expected_version} did not become healthy within {}s",
                timeout.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        if unit_property("ActiveState").await? == "failed"
            || unit_property("NRestarts").await? != restarts
        {
            kms_bail!("{UNIT} failed to start; see journalctl -u {UNIT}");
        }
        if is_healthy(&client, base_url, expected_version)
            .await
            .unwrap_or(false)
        {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::probe_base_url;

    #[test]
    fn probe_url_maps_wildcards_and_brackets_ipv6() {
        assert_eq!(
            probe_base_url("0.0.0.0", 9998, false),
            "http://127.0.0.1:9998"
        );
        assert_eq!(probe_base_url("", 9998, false), "http://127.0.0.1:9998");
        assert_eq!(probe_base_url("::", 9998, true), "https://[::1]:9998");
        assert_eq!(probe_base_url("fe80::1", 1, false), "http://[fe80::1]:1");
        assert_eq!(
            probe_base_url("kms.local", 443, true),
            "https://kms.local:443"
        );
    }
}
