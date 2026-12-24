//! `ckms pkcs11 bench` — real `dlopen()`-based load benchmark for the `cosmian_pkcs11`
//! PKCS#11 provider.
//!
//! Unlike `ckms bench` (which load-tests the KMIP REST API directly through
//! `KmsClient`), this command drives the *actual* Cryptoki C API of the built
//! `cosmian_pkcs11` shared library — the same call path real-world consumers
//! (Oracle TDE, OpenSSH, disk-encryption tools, ...) use.

pub(crate) mod criterion_bench;
pub(crate) mod error;
pub(crate) mod load;
pub(crate) mod ops;
pub(crate) mod report;
pub(crate) mod setup;

use std::{path::PathBuf, sync::Arc, time::Duration};

use clap::{Args, Parser};
use cosmian_kms_client::KmsClient;
use criterion_bench::{BenchSpeed, CriterionRunConfig, run_criterion};
pub(crate) use error::{BenchError, BenchResult};
use load::{LoadResult, SweepConfig, expand_bench_mode, run_all};
use ops::open_pool;

use super::verify::set_ckms_conf;
use crate::{
    actions::{
        bench::types::{BenchFilter, BenchMode},
        console,
    },
    error::{KmsCliError, result::KmsCliResult},
};

/// Real PKCS#11 (`dlopen()`) load benchmark for the `cosmian_pkcs11` provider.
#[derive(Parser, Debug)]
pub struct Pkcs11BenchAction {
    /// Path to the PKCS#11 shared library (`libcosmian_pkcs11.so` / `.dylib` / `.dll`).
    #[arg(long, value_name = "PATH")]
    pub(crate) dll: PathBuf,

    /// Explicit path to `ckms.toml`. When set, the `CKMS_CONF` environment
    /// variable is written before the library is loaded so that the provider
    /// picks up this configuration file.
    #[arg(long, value_name = "PATH")]
    pub(crate) conf: Option<PathBuf>,

    /// Value passed as the `C_Login` PIN: a bearer token (OIDC/JWT), or `<user>:<password>`
    /// when `[http_config.cosmian_conf]` is set (Auth Verifier login).
    /// Required when `ckms.toml` has `pkcs11_use_pin_as_access_token = true`.
    /// Accepted for interface parity with other `ckms pkcs11` subcommands.
    #[arg(long, value_name = "PIN")]
    pub(crate) token: Option<String>,

    /// Which operation family to benchmark.
    #[arg(long, value_enum, default_value_t = BenchMode::All)]
    pub(crate) mode: BenchMode,
    /// Algorithm and key-size filtering options
    #[clap(flatten)]
    pub(crate) filter: BenchFilter,

    /// Benchmark crypto operations executed directly on the HSM (`CryptoOracle`)
    /// via HSM-resident keys (`hsm::<slot>::...`), instead of software keys.
    #[arg(long, short = 'd')]
    pub(crate) delegated: bool,

    /// HSM slot ID used to build `hsm::<slot>::` unique identifiers with `--delegated`.
    #[arg(long, default_value_t = 0)]
    pub(crate) hsm_slot: usize,

    /// Comma-separated concurrency levels to sweep, e.g. "1,2,4,8,16".
    #[arg(long, default_value = "1,2,4,8,16")]
    pub(crate) concurrency: String,

    /// Measurement time per concurrency level, in seconds.
    #[arg(long, default_value_t = 20)]
    pub(crate) time: u64,

    /// Warmup time before each concurrency level's measurement, in seconds.
    #[arg(long, default_value_t = 5)]
    pub(crate) warmup: u64,

    /// Cooldown time between concurrency levels, in seconds.
    #[arg(long, default_value_t = 2)]
    pub(crate) cooldown: u64,

    /// Quick smoke test: 2s/level, concurrency=1,2, no warmup/cooldown,
    /// mode=encrypt (unless `--mode` was explicitly overridden).
    #[arg(long)]
    pub(crate) sanity: bool,

    /// Force every concurrent worker thread to share a **single** Cryptoki session
    /// (the pre-fix behavior) instead of giving each thread its own dedicated
    /// session (the default). Since
    /// `crate/clients/pkcs11/module/src/sessions.rs` now locks each session
    /// independently rather than behind one process-wide lock, this flag exists
    /// purely to reproduce the old single-session-contention numbers for direct
    /// before/after comparison — it does not reflect how a well-behaved,
    /// high-concurrency PKCS#11 consumer would actually use the provider.
    #[arg(long)]
    pub(crate) shared_session: bool,

    /// Optional `criterion` micro-benchmark run.
    #[clap(flatten)]
    pub(crate) criterion: CriterionOptions,
}

/// `criterion` micro-benchmark flags of [`Pkcs11BenchAction`].
#[derive(Args, Debug)]
pub(crate) struct CriterionOptions {
    /// Also run real `criterion`-crate single-operation micro-benchmarks, on top of
    /// the concurrency sweep that always runs — gives statistically rigorous
    /// per-call latency (mean/median/CI) in addition to the sweep's
    /// concurrent-load throughput/percentiles. Writes `criterion.json` alongside
    /// `load_pkcs11.json`, so the generated report gets both a "Load Tests" and a
    /// "Criterion Benchmarks" section from a single invocation.
    #[arg(long)]
    pub(crate) criterion: bool,

    /// Criterion speed preset (only used with `--criterion`).
    #[arg(long, value_enum, default_value_t = BenchSpeed::Quick)]
    pub(crate) speed: BenchSpeed,
}

fn parse_concurrency(spec: &str) -> BenchResult<Vec<usize>> {
    spec.split(',')
        .map(|s| {
            let value = s
                .trim()
                .parse::<usize>()
                .map_err(|e| BenchError::Setup(format!("invalid --concurrency value: {e}")))?;
            if value == 0 {
                return Err(BenchError::Setup(
                    "--concurrency values must be at least 1".to_owned(),
                ));
            }
            Ok(value)
        })
        .collect()
}

fn print_results(results: &[LoadResult]) -> KmsCliResult<()> {
    let header = format!(
        "{:<18} {:>12} {:>14} {:>10} {:>10} {:>10} {:>10}",
        "operation", "concurrency", "throughput/s", "p50 (ms)", "p95 (ms)", "p99 (ms)", "samples"
    );
    let rows = results.iter().map(|r| {
        format!(
            "{:<18} {:>12} {:>14.1} {:>10.3} {:>10.3} {:>10.3} {:>10}",
            r.operation, r.concurrency, r.throughput_ops, r.p50_ms, r.p95_ms, r.p99_ms, r.samples
        )
    });
    let table: Vec<String> = std::iter::once(header).chain(rows).collect();
    console::Stdout::new(&table.join("\n")).write()
}

impl Pkcs11BenchAction {
    pub(crate) async fn process(&self, kms_rest_client: KmsClient) -> KmsCliResult<()> {
        let config = kms_rest_client.config.clone();
        drop(kms_rest_client);

        let mut time = self.time;
        let mut warmup = self.warmup;
        let mut cooldown = self.cooldown;

        let concurrency_levels = if self.sanity {
            time = 2;
            warmup = 0;
            cooldown = 0;
            vec![1, 2]
        } else {
            parse_concurrency(&self.concurrency).map_err(|e| KmsCliError::Default(e.to_string()))?
        };

        let sweep_config = SweepConfig {
            concurrency_levels,
            measure_time: Duration::from_secs(time),
            warmup_time: Duration::from_secs(warmup),
            cooldown_time: Duration::from_secs(cooldown),
        };

        let modes = expand_bench_mode(self.mode, Some(&self.filter));
        if modes.is_empty() {
            return Err(KmsCliError::Default(
                "No benchmark operations matched the selected mode and filter".to_owned(),
            ));
        }

        let dll = self.dll.clone();
        let conf = self.conf.clone();
        let _token = self.token.clone();
        let shared_session = self.shared_session;
        let criterion = self.criterion.criterion;
        let speed = self.criterion.speed;
        let delegated = self.delegated;
        let hsm_slot = self.hsm_slot;

        tokio::task::spawn_blocking(move || -> KmsCliResult<()> {
            let rt = tokio::runtime::Runtime::new()
                .map_err(|e| KmsCliError::Default(format!("failed to start Tokio runtime: {e}")))?;
            let client = KmsClient::new_with_config(config)
                .map_err(|e| KmsCliError::Default(e.to_string()))?;

            let setup = rt
                .block_on(setup::provision_bench_keys(&client, delegated, hsm_slot))
                .map_err(|e| KmsCliError::Default(e.to_string()))?;
            // Ed25519 / secp256k1 keys are only provisioned when `modes` (which only
            // contains them in non-FIPS builds) asks for them.
            let setup = rt
                .block_on(setup::provision_optional_keys(
                    setup, &client, &modes, delegated, hsm_slot,
                ))
                .map_err(|e| KmsCliError::Default(e.to_string()))?;

            if let Some(conf_path) = conf {
                set_ckms_conf(&conf_path)?;
            }

            let pool_size = if shared_session {
                1
            } else {
                sweep_config
                    .concurrency_levels
                    .iter()
                    .copied()
                    .max()
                    .unwrap_or(1)
            };
            let hsm_prefix = delegated.then(|| Arc::<str>::from(format!("hsm::{hsm_slot}")));
            let pool = open_pool(&dll, pool_size, hsm_prefix.as_ref())
                .map_err(|e| KmsCliError::Default(e.to_string()))?;

            let results = run_all(
                &modes,
                &pool.sessions,
                &setup,
                &sweep_config,
                hsm_prefix.as_deref(),
            )
            .map_err(|e| KmsCliError::Default(e.to_string()))?;
            print_results(&results)?;
            report::write_load_json(&results).map_err(|e| KmsCliError::Default(e.to_string()))?;

            if criterion {
                run_criterion(
                    &modes,
                    &pool.sessions,
                    hsm_prefix.as_deref(),
                    &setup,
                    &CriterionRunConfig {
                        speed,
                        measurement_time: sweep_config.measure_time,
                    },
                )
                .map_err(|e| KmsCliError::Default(e.to_string()))?;
            }

            Ok(())
        })
        .await
        .map_err(|e| KmsCliError::Default(format!("Benchmark task panicked: {e}")))?
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::{Pkcs11BenchAction, parse_concurrency};

    #[test]
    fn rejects_zero_concurrency() {
        for input in ["0", "1,0,2"] {
            assert_eq!(
                parse_concurrency(input)
                    .err()
                    .map(|error| error.to_string())
                    .as_deref(),
                Some("benchmark error: --concurrency values must be at least 1")
            );
        }
    }

    #[test]
    fn parses_positive_concurrency_levels() {
        assert_eq!(parse_concurrency("1, 2,8").ok(), Some(vec![1, 2, 8]));
    }

    #[test]
    fn parses_delegated_hsm_slot() {
        let action = Pkcs11BenchAction::try_parse_from([
            "bench",
            "--dll",
            "/tmp/libcosmian_pkcs11.so",
            "--delegated",
            "--hsm-slot",
            "42",
        ]);
        assert!(action.is_ok());
        let Ok(action) = action else {
            return;
        };
        assert!(action.delegated);
        assert_eq!(action.hsm_slot, 42);
    }
}

#[cfg(test)]
mod characterization_tests {
    use std::{env, path::PathBuf};

    use ::clap::Parser as _;
    use cosmian_config_utils::ConfigUtils;
    use cosmian_kms_client::KmsClientConfig;
    use serde::{Deserialize, Serialize};
    use serial_test::serial;
    use test_kms_server::start_default_test_kms_server;

    use super::Pkcs11BenchAction;
    use crate::actions::bench::output::criterion_home;

    /// Same on-disk layout as the `ckms.toml` read by the PKCS#11 provider.
    #[derive(Serialize, Deserialize, Debug, Default)]
    struct ProviderConf {
        #[serde(flatten)]
        kms_config: KmsClientConfig,
    }

    impl ConfigUtils for ProviderConf {}

    fn provider_dylib() -> PathBuf {
        let name = format!(
            "{}cosmian_pkcs11{}",
            env::consts::DLL_PREFIX,
            env::consts::DLL_SUFFIX
        );
        // The test binary sits in `target/<profile>/deps/` or, with the per-package build
        // directory layout of recent cargo, a few levels deeper: look in every ancestor.
        let exe = env::current_exe().unwrap();
        exe.ancestors()
            .skip(1)
            .map(|dir| dir.join(&name))
            .find(|path| path.exists())
            .unwrap_or_else(|| PathBuf::from(name))
    }

    #[test]
    fn characterization_pkcs11_bench_action_defaults() {
        let a = Pkcs11BenchAction::try_parse_from(["bench", "--dll", "/x/lib.so"]).unwrap();
        assert_eq!(
            format!(
                "{:?} {:?} {:?} {:?} {:?} {} {} {} {} {} {} {} {} {:?}",
                a.dll,
                a.conf,
                a.token,
                a.mode,
                a.filter,
                a.delegated,
                a.hsm_slot,
                a.concurrency,
                a.time,
                a.warmup,
                a.cooldown,
                a.sanity,
                a.shared_session,
                a.criterion.speed
            ),
            "\"/x/lib.so\" None None All BenchFilter { algorithms: [], key_sizes: [] } false 0 1,2,4,8,16 20 5 2 false false Quick"
        );
    }

    /// Full sanity sweep (2 s per level) of the real `libcosmian_pkcs11` provider against the
    /// in-process test server. Needs `cargo build -p cosmian_pkcs11 --features non-fips` first (the
    /// non-fips CI flow does it); `cosmian_pkcs11` cannot be built in FIPS mode, so the test is
    /// reported as ignored there instead of failing on the missing library.
    #[tokio::test]
    #[cfg_attr(
        not(feature = "non-fips"),
        ignore = "needs libcosmian_pkcs11, which is only built with the non-fips feature"
    )]
    #[serial(bench_files)]
    async fn characterization_pkcs11_bench_process_sanity_aes_gcm() {
        let dylib = provider_dylib();
        assert!(
            dylib.exists(),
            "{} not built: run `cargo build -p cosmian_pkcs11 --features non-fips` first",
            dylib.display()
        );
        let ctx = start_default_test_kms_server().await;
        let conf = env::temp_dir().join(format!(
            "pkcs11_bench_characterization_{}.toml",
            ctx.server_port
        ));
        ProviderConf {
            kms_config: ctx.owner_client_config.clone(),
        }
        .to_toml(conf.to_str().unwrap())
        .unwrap();
        let action = Pkcs11BenchAction::try_parse_from([
            "bench",
            "--dll",
            dylib.to_str().unwrap(),
            "--conf",
            conf.to_str().unwrap(),
            "--sanity",
            "--mode",
            "encrypt",
            "-a",
            "aes-gcm",
        ])
        .unwrap();
        action.process(ctx.get_owner_client()).await.unwrap();
        std::fs::remove_file(conf).unwrap();
        std::fs::remove_file(criterion_home().join("load_pkcs11.json")).unwrap();
    }
}
