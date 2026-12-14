// SPDX-License-Identifier: AGPL-3.0-only

use serde::{Deserialize, Serialize};

/// Execution status for a pipeline run, job, case, or step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Status {
    /// Waiting to start.
    Pending,
    /// Currently executing.
    Running,
    /// Completed successfully.
    Passed,
    /// Completed with failure.
    Failed,
    /// Skipped (not executed).
    Skipped,
    /// Terminated early due to cancellation.
    Cancelled,
}

/// Typed classification for a recorded failure without leaking raw diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FailureKind {
    /// Failed during environment setup, driver launch, or startup.
    Startup,
    /// Failed a test expectation or assertion.
    Assertion,
    /// Exceeded an execution or wait deadline.
    Timeout,
    /// Failed due to an operational or runtime error.
    Execution,
}

impl Status {
    /// Returns [`Status::Passed`] when `passed` is `true`, otherwise [`Status::Failed`].
    pub fn completed(passed: bool) -> Self {
        if passed { Self::Passed } else { Self::Failed }
    }

    /// Returns `true` when the status represents a finished run ([`Status::Passed`], [`Status::Failed`], or [`Status::Cancelled`]).
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Passed | Self::Failed | Self::Cancelled)
    }

    /// Returns the canonical lowercase string representation of this status.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
            Self::Cancelled => "cancelled",
        }
    }

    /// Transitions [`Status::Pending`] to [`Status::Skipped`], leaving other statuses unchanged.
    pub fn skip_if_pending(&mut self) {
        if *self == Self::Pending {
            *self = Self::Skipped;
        }
    }
}

/// Structured reason explaining why a job, case, or step was skipped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SkipReason {
    /// Skipped because an `if` / `when` condition evaluated to `false`.
    ConditionFalse,
    /// Skipped because one or more upstream `dependencies` (`needs`) did not succeed.
    DependencyFailed,
    /// Skipped because `--fail-fast` stopped dispatching after an earlier failure.
    FailFast,
    /// Skipped because it did not match `--filter` or rerun selection.
    Filtered,
    /// Skipped because it was assigned to a different deterministic execution shard.
    ShardExcluded,
}

impl SkipReason {
    /// Returns a concise human-readable label for terminal and UI rendering.
    pub fn label(self) -> &'static str {
        match self {
            Self::ConditionFalse => "condition false",
            Self::DependencyFailed => "dependency failed",
            Self::FailFast => "fail-fast",
            Self::Filtered => "filtered",
            Self::ShardExcluded => "shard excluded",
        }
    }
}

/// Historical and root-cause provenance classification for a failure diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FailureOrigin {
    /// Previously passing item that started failing in the current run.
    NewRegression,
    /// Item exhibiting intermittent pass/fail oscillations across recent runs or retries.
    KnownFlaky,
    /// Item failing consistently across consecutive recent runs (or deterministic failure).
    PersistentFailure,
    /// Failure attributed to host/CI environment, timeout, port collision, missing tool, digest, or sandbox.
    EnvironmentIssue,
}

impl FailureOrigin {
    /// Short human-readable label for terminal and UI badges.
    pub const fn label(self) -> &'static str {
        match self {
            Self::NewRegression => "New regression",
            Self::KnownFlaky => "Known flaky",
            Self::PersistentFailure => "Persistent failure",
            Self::EnvironmentIssue => "Environment issue",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Status;

    #[test]
    fn status_as_str_matches_canonical_serde_representation() {
        for status in [
            Status::Pending,
            Status::Running,
            Status::Passed,
            Status::Failed,
            Status::Skipped,
            Status::Cancelled,
        ] {
            let serialized = serde_json::to_value(status).unwrap();
            assert_eq!(serialized.as_str(), Some(status.as_str()));
        }
    }
}
