// SPDX-License-Identifier: AGPL-3.0-only

//! Async execution combinators preserving independent failures, cleanup, and deadlines.

use std::{future::Future, io, time::Duration};

use kat0_pipeline_engine::RetryPolicy;
use tokio::time::{sleep, timeout};

use crate::error::{BoxError, CombinedError, RunResult, classify_error};

/// Runs two independent branches concurrently without cancelling either on error.
pub async fn join(
    left: impl Future<Output = RunResult>,
    right: impl Future<Output = RunResult>,
) -> RunResult {
    let (left, right) = tokio::join!(left, right);
    combine(left, right)
}

/// Runs `work` on a resource and guarantees `cleanup` runs afterwards, preserving both errors.
pub async fn with_cleanup<R, T>(
    mut resource: R,
    work: impl AsyncFnOnce(&mut R) -> RunResult<T>,
    cleanup: impl AsyncFnOnce(R) -> RunResult,
) -> RunResult<T> {
    let result = work(&mut resource).await;
    combine_value(result, cleanup(resource).await)
}

/// Combines two [`RunResult`] values without discarding either error.
pub fn combine(first: RunResult, second: RunResult) -> RunResult {
    match (first, second) {
        (Ok(()), other) | (other, Ok(())) => other,
        (Err(first), Err(second)) => Err(CombinedError::new(first, second).into()),
    }
}

/// Combines a value-bearing primary result with a cleanup result without discarding either error.
pub fn combine_value<T>(primary: RunResult<T>, cleanup: RunResult) -> RunResult<T> {
    match (primary, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Ok(_), Err(cleanup_err)) => Err(cleanup_err),
        (Err(primary_err), Ok(())) => Err(primary_err),
        (Err(primary_err), Err(cleanup_err)) => {
            Err(CombinedError::new(primary_err, cleanup_err).into())
        }
    }
}

/// Awaits `work` within `limit`, returning an `io::ErrorKind::TimedOut` error on expiration.
pub async fn within<T, E: Into<BoxError>>(
    limit: Duration,
    work: impl Future<Output = Result<T, E>>,
) -> RunResult<T> {
    timeout(limit, work)
        .await
        .map_err(|_| {
            let label = if limit.subsec_millis() == 0 && limit.as_secs() > 0 {
                format!("{}s", limit.as_secs())
            } else {
                format!("{}ms", limit.as_millis())
            };
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("Operation exceeded the {label} deadline"),
            )
        })?
        .map_err(Into::into)
}

/// Retries an async operation according to `policy`, passing the 1-based attempt number to `work`.
pub async fn retry<T, E, F, Fut>(policy: &RetryPolicy, mut work: F) -> RunResult<T>
where
    E: Into<BoxError>,
    F: FnMut(u16) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    policy.validate()?;
    let mut attempt: u16 = 1;
    loop {
        match work(attempt).await.map_err(Into::into) {
            Ok(value) => return Ok(value),
            Err(error) => {
                let kind = classify_error(error.as_ref());
                if !policy.should_retry(attempt, kind) {
                    return Err(error);
                }
                let delay = policy.delay_ms(attempt);
                if delay > 0 {
                    sleep(Duration::from_millis(delay)).await;
                }
                attempt = attempt.saturating_add(1);
            }
        }
    }
}
