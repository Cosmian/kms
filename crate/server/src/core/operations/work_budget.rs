//! CPU budget of a request and global limit on concurrent CPU-heavy work.
//!
//! Per-item caps (PBKDF2 iterations, RSA modulus size) leave a batch of thousands of maximal
//! items free to pin the blocking pool for hours. Each [`process_message`](super::message) call
//! therefore shares one budget between its items, and all CPU-heavy tasks of the process share
//! a pool of permits sized to the available cores, so a few concurrent requests queue instead
//! of saturating every core.

use std::{
    num::NonZeroUsize,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};

use cosmian_kms_server_database::reexport::cosmian_kmip::kmip_0::kmip_types::ErrorReason;
use tokio::sync::Semaphore;

use crate::{error::KmsError, result::KResult};

/// Work one request message may spend, in PBKDF2 HMAC iterations (a few hundred nanoseconds
/// each, so about a minute of one core). An RSA key generation costs `bits^4 / 50e6` units
/// (2048 bits: 0.35 M, 4096: 5.6 M, 8192: 90 M, 16384: 1.4 G). The first costly item of a
/// message always runs, whatever its cost, so a single maximal item stays possible; it just
/// leaves nothing for the following ones.
pub(crate) const MAX_REQUEST_WORK: u64 = 300_000_000;

/// Remaining work of the request message being processed.
pub(crate) type RequestBudget = Arc<AtomicU64>;

tokio::task_local! {
    static REMAINING: RequestBudget;
}

static CPU_PERMITS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    Arc::new(Semaphore::new(
        std::thread::available_parallelism().map_or(1, NonZeroUsize::get),
    ))
});

/// A fresh budget of [`MAX_REQUEST_WORK`] units.
pub(crate) fn new_budget() -> RequestBudget {
    Arc::new(AtomicU64::new(MAX_REQUEST_WORK))
}

/// Runs `future` so that the work it charges is taken from `budget`.
pub(crate) async fn with_budget<F: Future>(budget: RequestBudget, future: F) -> F::Output {
    REMAINING.scope(budget, future).await
}

/// Takes `cost` units from the current request budget; a no-op outside [`with_budget`]. An
/// untouched budget accepts any single cost (see [`MAX_REQUEST_WORK`]).
fn charge(cost: u64) -> KResult<()> {
    let Ok(charged) = REMAINING.try_with(|remaining| {
        let mut left = remaining.load(Ordering::Relaxed);
        loop {
            let next = if left == MAX_REQUEST_WORK {
                left.saturating_sub(cost)
            } else {
                left.checked_sub(cost).ok_or(left)?
            };
            match remaining.compare_exchange_weak(left, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return Ok(()),
                Err(actual) => left = actual,
            }
        }
    }) else {
        return Ok(());
    };
    charged.map_err(|left: u64| {
        KmsError::Kmip21Error(
            ErrorReason::Server_Limit_Exceeded,
            format!(
                "the request exceeds its CPU budget: this operation costs {cost} work units, \
                 {left} left of {MAX_REQUEST_WORK}"
            ),
        )
    })
}

/// Cost of generating an RSA key of `bits` bits.
pub(crate) const fn rsa_keygen_cost(bits: u64) -> u64 {
    bits.saturating_pow(4) / 50_000_000
}

/// Charges `cost` to the request budget, waits for a CPU permit and runs `work` on the blocking
/// pool. The permit is held until `work` returns, even if the caller is dropped meanwhile,
/// because a running blocking task cannot be cancelled.
pub(crate) async fn run_cpu_heavy<T: Send + 'static>(
    what: &'static str,
    cost: u64,
    work: impl FnOnce() -> KResult<T> + Send + 'static,
) -> KResult<T> {
    charge(cost)?;
    let permit = Arc::clone(&CPU_PERMITS)
        .acquire_owned()
        .await
        .map_err(|e| KmsError::Default(format!("{what}: CPU limiter closed: {e}")))?;
    tokio::task::spawn_blocking(move || {
        let result = work();
        drop(permit);
        result
    })
    .await
    .map_err(|e| KmsError::Default(format!("{what} task failed: {e}")))?
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "tests: a panic is the failure signal"
)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn work_beyond_the_budget_is_refused_and_unscoped_work_is_free() -> KResult<()> {
        run_cpu_heavy("free", u64::MAX, || Ok(())).await?;

        with_budget(Arc::new(AtomicU64::new(10)), async {
            run_cpu_heavy("first", 6, || Ok(())).await?;
            let err = run_cpu_heavy("second", 6, || Ok(())).await;
            assert!(
                matches!(
                    err,
                    Err(KmsError::Kmip21Error(ErrorReason::Server_Limit_Exceeded, _))
                ),
                "{err:?}"
            );
            run_cpu_heavy("rest", 4, || Ok(())).await
        })
        .await
    }

    #[tokio::test]
    async fn the_first_item_may_exceed_the_budget_but_leaves_nothing() -> KResult<()> {
        with_budget(new_budget(), async {
            run_cpu_heavy("maximal", rsa_keygen_cost(16_384), || Ok(())).await?;
            let next = run_cpu_heavy("next", 1, || Ok(())).await;
            assert!(
                matches!(
                    next,
                    Err(KmsError::Kmip21Error(ErrorReason::Server_Limit_Exceeded, _))
                ),
                "{next:?}"
            );
            Ok(())
        })
        .await
    }
}
