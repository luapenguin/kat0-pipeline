// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded, deterministic retry policies, backoff strategies, and run-wide retry budgets.

use std::collections::BTreeSet;

use kat0_pipeline_protocol::{limits::MAX_RETRIES_PER_ITEM, model::FailureKind};
use serde::{Deserialize, Serialize};

use crate::EngineError;

/// Maximum backoff delay allowed per retry attempt (10 minutes).
pub const MAX_BACKOFF_MS: u64 = 600_000;

/// Deterministic delay calculation strategy between retry attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum BackoffStrategy {
    /// Constant delay in milliseconds before each retry.
    Fixed {
        /// Delay between retries in milliseconds (`0..=MAX_BACKOFF_MS`).
        delay_ms: u64,
    },
    /// Exponential backoff (`base_ms * 2^(attempt - 1)`), capped at `max_ms`.
    Exponential {
        /// Initial delay in milliseconds before the first retry (`0..=MAX_BACKOFF_MS`).
        base_ms: u64,
        /// Maximum delay ceiling in milliseconds (`base_ms..=MAX_BACKOFF_MS`).
        max_ms: u64,
    },
}

impl Default for BackoffStrategy {
    fn default() -> Self {
        Self::Fixed { delay_ms: 0 }
    }
}

impl BackoffStrategy {
    /// Validates that backoff durations stay within safe upper bounds.
    pub fn validate(self) -> Result<(), EngineError> {
        match self {
            Self::Fixed { delay_ms } => {
                if delay_ms > MAX_BACKOFF_MS {
                    return Err(EngineError::new(format!(
                        "Retry delay {delay_ms}ms exceeds maximum of {MAX_BACKOFF_MS}ms"
                    )));
                }
            }
            Self::Exponential { base_ms, max_ms } => {
                if base_ms > MAX_BACKOFF_MS || max_ms > MAX_BACKOFF_MS {
                    return Err(EngineError::new(format!(
                        "Retry backoff exceeds maximum of {MAX_BACKOFF_MS}ms"
                    )));
                }
                if max_ms < base_ms {
                    return Err(EngineError::new(
                        "Exponential backoff max_ms must be greater than or equal to base_ms",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Computes the deterministic delay in milliseconds after `failed_attempt` (`1`-based).
    pub fn delay_ms(self, failed_attempt: u16) -> u64 {
        let exponent = u32::from(failed_attempt.saturating_sub(1)).min(30);
        match self {
            Self::Fixed { delay_ms } => delay_ms.min(MAX_BACKOFF_MS),
            Self::Exponential { base_ms, max_ms } => {
                let multiplier = 1u64.checked_shl(exponent).unwrap_or(u64::MAX);
                base_ms
                    .saturating_mul(multiplier)
                    .min(max_ms)
                    .min(MAX_BACKOFF_MS)
            }
        }
    }

    /// Computes the delay with deterministic full-range jitter bounded to `[delay / 2, delay]`.
    pub fn delay_ms_with_jitter(self, failed_attempt: u16, seed: u64) -> u64 {
        let base = self.delay_ms(failed_attempt);
        if base <= 1 {
            return base;
        }
        let half = base / 2;
        let span = base - half;
        let mixed = splitmix64(seed ^ u64::from(failed_attempt));
        half + (mixed % (span + 1))
    }
}

/// Retry policy governing automatic retries for a job, case, or step.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryPolicy {
    /// Maximum number of retries after the initial attempt (`0..=MAX_RETRIES_PER_ITEM`).
    #[serde(default)]
    pub max_retries: u16,
    /// Backoff strategy applied before each retry attempt.
    #[serde(default)]
    pub backoff: BackoffStrategy,
    /// Optional set of [`FailureKind`] categories eligible for retry (empty means retry any kind).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub retry_on: BTreeSet<FailureKind>,
}

impl RetryPolicy {
    /// Returns a policy with retries disabled.
    pub fn none() -> Self {
        Self::default()
    }

    /// Returns a policy with up to `max_retries` attempts and a fixed `delay_ms` backoff.
    pub fn fixed(max_retries: u16, delay_ms: u64) -> Self {
        Self {
            max_retries,
            backoff: BackoffStrategy::Fixed { delay_ms },
            retry_on: BTreeSet::new(),
        }
    }

    /// Returns a policy with exponential backoff capped at `max_ms`.
    pub fn exponential(max_retries: u16, base_ms: u64, max_ms: u64) -> Self {
        Self {
            max_retries,
            backoff: BackoffStrategy::Exponential { base_ms, max_ms },
            retry_on: BTreeSet::new(),
        }
    }

    /// Restricts retries to failures matching one of `kinds`.
    pub fn with_retry_on(mut self, kinds: impl IntoIterator<Item = FailureKind>) -> Self {
        self.retry_on = kinds.into_iter().collect();
        self
    }

    /// Validates retry count and backoff bounds against protocol limits.
    pub fn validate(&self) -> Result<(), EngineError> {
        if usize::from(self.max_retries) > MAX_RETRIES_PER_ITEM {
            return Err(EngineError::new(format!(
                "max_retries ({}) exceeds protocol limit of {MAX_RETRIES_PER_ITEM}",
                self.max_retries
            )));
        }
        self.backoff.validate()
    }

    /// Returns `true` when `failed_attempt` (`1`-based) is eligible for another retry.
    pub fn should_retry(&self, failed_attempt: u16, kind: FailureKind) -> bool {
        if self.max_retries == 0 || failed_attempt == 0 || failed_attempt > self.max_retries {
            return false;
        }
        self.retry_on.is_empty() || self.retry_on.contains(&kind)
    }

    /// Returns the backoff delay in milliseconds before retrying after `failed_attempt`.
    pub fn delay_ms(&self, failed_attempt: u16) -> u64 {
        self.backoff.delay_ms(failed_attempt)
    }
}

/// Run-wide retry cap preventing retry storms across large pipelines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetryBudget {
    max_total: Option<usize>,
    consumed: usize,
}

impl RetryBudget {
    /// Creates an unbounded retry budget (each item still respects `MAX_RETRIES_PER_ITEM`).
    pub fn unlimited() -> Self {
        Self {
            max_total: None,
            consumed: 0,
        }
    }

    /// Creates a budget permitting at most `max_total` retries across the entire run.
    pub fn bounded(max_total: usize) -> Self {
        Self {
            max_total: Some(max_total),
            consumed: 0,
        }
    }

    /// Attempts to reserve one retry slot from the budget.
    pub fn try_consume(&mut self) -> bool {
        if let Some(limit) = self.max_total
            && self.consumed >= limit
        {
            return false;
        }
        self.consumed = self.consumed.saturating_add(1);
        true
    }

    /// Returns the number of retries consumed so far.
    pub fn consumed(&self) -> usize {
        self.consumed
    }

    /// Returns the remaining retry slots, or `None` when unlimited.
    pub fn remaining(&self) -> Option<usize> {
        self.max_total
            .map(|limit| limit.saturating_sub(self.consumed))
    }
}

/// Decision returned when a failed item is approved for retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryDecision {
    /// Next 1-based attempt number (`>= 2`).
    pub next_attempt: u16,
    /// Backoff delay in milliseconds before starting `next_attempt`.
    pub delay_ms: u64,
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_policy_bounds_and_computes_backoffs() {
        let fixed = RetryPolicy::fixed(3, 250).with_retry_on([FailureKind::Timeout]);
        fixed.validate().unwrap();
        assert!(fixed.should_retry(1, FailureKind::Timeout));
        assert!(fixed.should_retry(3, FailureKind::Timeout));
        assert!(!fixed.should_retry(4, FailureKind::Timeout));
        assert!(!fixed.should_retry(1, FailureKind::Assertion));
        assert_eq!(fixed.delay_ms(1), 250);
        assert_eq!(fixed.delay_ms(3), 250);

        let exp = RetryPolicy::exponential(4, 100, 350);
        exp.validate().unwrap();
        assert_eq!(exp.delay_ms(1), 100);
        assert_eq!(exp.delay_ms(2), 200);
        assert_eq!(exp.delay_ms(3), 350);
        assert_eq!(exp.delay_ms(4), 350);

        let jittered = exp.backoff.delay_ms_with_jitter(2, 42);
        assert!((100..=200).contains(&jittered));

        assert!(
            RetryPolicy::fixed((MAX_RETRIES_PER_ITEM + 1) as u16, 0)
                .validate()
                .is_err()
        );
        assert!(
            RetryPolicy::fixed(1, MAX_BACKOFF_MS + 1)
                .validate()
                .is_err()
        );
        assert!(RetryPolicy::exponential(1, 500, 100).validate().is_err());
    }

    #[test]
    fn enforces_run_wide_retry_budget() {
        let mut budget = RetryBudget::bounded(2);
        assert_eq!(budget.remaining(), Some(2));
        assert!(budget.try_consume());
        assert!(budget.try_consume());
        assert!(!budget.try_consume());
        assert_eq!(budget.consumed(), 2);
        assert_eq!(budget.remaining(), Some(0));
    }
}
