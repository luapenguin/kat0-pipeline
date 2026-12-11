// SPDX-License-Identifier: AGPL-3.0-only

//! Historical multi-run flaky test statistical analysis and informational quarantine policies.
//!
//! Pure Layer 1 domain engine:
//! - Operates over a sliding window of up to [`MAX_FLAKY_WINDOW`] observations per `(job_id, case_id)`.
//! - Computes deterministic oscillation rate (`pass <-> fail`), same-commit/branch oscillation
//!   boost, retry-recovery rate, [`FailureKind`] breakdown, and bounded `flake_score` (`0.0..=1.0`).
//! - Quarantine policies (`--quarantine-file`) are strictly **informational** by default so real
//!   failures are never silently masked (*Secure by Default*).

use std::collections::{BTreeMap, BTreeSet};

use kat0_pipeline_protocol::{
    limits::{MAX_FLAKY_WINDOW, MAX_ID_BYTES, MAX_TITLE_BYTES, MAX_WORKFLOW_BYTES},
    model::{FailureKind, Status},
};
use serde::{Deserialize, Serialize};

use crate::EngineError;

/// Current schema version for informational quarantine policy files.
pub const QUARANTINE_SCHEMA_VERSION: u32 = 1;

/// Default sliding window size for flaky test statistics.
pub const DEFAULT_FLAKY_WINDOW: usize = 20;

/// Default `flake_score` threshold above which a case is flagged as flaky.
pub const DEFAULT_FLAKY_THRESHOLD: f64 = 0.15;

/// Single informational quarantine rule identifying a known flaky test case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineEntry {
    /// Owning job identifier.
    pub job_id: String,
    /// Case identifier (or `"*"` for job-level entries).
    pub case_id: String,
    /// Human-readable rationale / tracking issue reference.
    #[serde(default)]
    pub reason: String,
}

/// Informational quarantine configuration loaded from TOML or JSON.
///
/// Quarantined cases are annotated in `stats --flaky` output without silencing run failures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantinePolicy {
    /// Must equal [`QUARANTINE_SCHEMA_VERSION`] (`1`).
    pub schema_version: u32,
    /// List of known flaky cases annotated as quarantined.
    #[serde(default)]
    pub cases: Vec<QuarantineEntry>,
}

impl Default for QuarantinePolicy {
    fn default() -> Self {
        Self {
            schema_version: QUARANTINE_SCHEMA_VERSION,
            cases: Vec::new(),
        }
    }
}

impl QuarantinePolicy {
    /// Parses and validates a TOML quarantine policy document.
    pub fn parse_toml(input: &str) -> Result<Self, EngineError> {
        check_policy_size(input)?;
        let parsed: Self = toml::from_str(input)
            .map_err(|err| EngineError::new(format!("Invalid TOML quarantine policy: {err}")))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Parses and validates a JSON quarantine policy document.
    pub fn parse_json(input: &str) -> Result<Self, EngineError> {
        check_policy_size(input)?;
        let parsed: Self = serde_json::from_str(input)
            .map_err(|err| EngineError::new(format!("Invalid JSON quarantine policy: {err}")))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validates schema version, identifiers, and bounded strings.
    pub fn validate(&self) -> Result<(), EngineError> {
        if self.schema_version != QUARANTINE_SCHEMA_VERSION {
            return Err(EngineError::new(format!(
                "Unsupported quarantine schema_version {}; expected {QUARANTINE_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        let mut seen = BTreeSet::new();
        for entry in &self.cases {
            if entry.job_id.is_empty()
                || entry.job_id.len() > MAX_ID_BYTES
                || entry.job_id.chars().any(char::is_control)
            {
                return Err(EngineError::new(format!(
                    "Invalid quarantine job_id {:?}",
                    entry.job_id
                )));
            }
            if entry.case_id.is_empty()
                || entry.case_id.len() > MAX_ID_BYTES
                || entry.case_id.chars().any(char::is_control)
            {
                return Err(EngineError::new(format!(
                    "Invalid quarantine case_id {:?}",
                    entry.case_id
                )));
            }
            if entry.reason.len() > MAX_TITLE_BYTES || entry.reason.chars().any(char::is_control) {
                return Err(EngineError::new(format!(
                    "Invalid quarantine reason for {}/{}",
                    entry.job_id, entry.case_id
                )));
            }
            if !seen.insert((entry.job_id.as_str(), entry.case_id.as_str())) {
                return Err(EngineError::new(format!(
                    "Duplicate quarantine entry for {}/{}",
                    entry.job_id, entry.case_id
                )));
            }
        }
        Ok(())
    }

    /// Returns the quarantine reason if `(job_id, case_id)` is marked as quarantined.
    pub fn quarantine_reason(&self, job_id: &str, case_id: &str) -> Option<&str> {
        self.cases
            .iter()
            .find(|entry| entry.job_id == job_id && entry.case_id == case_id)
            .map(|entry| entry.reason.as_str())
    }
}

fn check_policy_size(input: &str) -> Result<(), EngineError> {
    if input.len() > MAX_WORKFLOW_BYTES {
        return Err(EngineError::new(format!(
            "Quarantine policy exceeds maximum of {} KiB",
            MAX_WORKFLOW_BYTES / 1024
        )));
    }
    Ok(())
}

/// Single historical execution outcome for a test case (or test job without sub-cases).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseRunObservation {
    /// Run identifier owning this observation.
    pub run_id: String,
    /// Optional Git commit SHA active during the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_sha: Option<String>,
    /// Optional Git branch name active during the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Terminal execution status of the case in this run.
    pub status: Status,
    /// Number of attempts executed (`>= 1`).
    pub attempt_count: u16,
    /// Whether this run passed only after retrying a prior failed attempt.
    pub flaky: bool,
    /// Optional failure classification when failed (or last failed attempt kind).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_kind: Option<FailureKind>,
    /// Execution duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Run start timestamp in UNIX milliseconds (used for chronological ordering).
    pub started_at_ms: u64,
}

/// Aggregated historical flakiness metrics for one `(job_id, case_id)` over the sliding window.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlakyCaseStats {
    /// Job identifier.
    pub job_id: String,
    /// Case identifier (or `job_id` when aggregated at job level).
    pub case_id: String,
    /// Number of executed (`Passed` or `Failed`) observations analyzed in the window.
    pub sample_count: usize,
    /// Total passed runs in the window (including flaky passes).
    pub pass_count: usize,
    /// Total failed runs in the window.
    pub fail_count: usize,
    /// Runs that passed after at least one failed retry attempt.
    pub retry_pass_count: usize,
    /// Count of consecutive `Passed <-> Failed` state flips across the window.
    pub oscillation_count: usize,
    /// Fraction of transitions that flipped between `Passed` and `Failed` (`0.0..=1.0`).
    pub oscillation_rate: f64,
    /// Fraction of runs that required a retry to pass (`0.0..=1.0`).
    pub retry_success_rate: f64,
    /// Failure counts broken down by [`FailureKind`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub failure_breakdown: BTreeMap<FailureKind, usize>,
    /// Composite flakiness score in `0.0..=1.0` (`0.0` = consistently passing or failing).
    pub flake_score: f64,
    /// Mean observed duration in milliseconds across timed runs.
    pub avg_duration_ms: u64,
    /// Informational flag indicating whether this case matches a [`QuarantinePolicy`] entry.
    pub quarantined: bool,
    /// Optional quarantine reason when [`Self::quarantined`] is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_reason: Option<String>,
}

/// Complete historical flaky analysis report returned by [`analyze_flaky_history`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlakyReport {
    /// Sliding window size applied per case.
    pub window: usize,
    /// Minimum `flake_score` threshold used to include cases in [`Self::flaky_cases`].
    pub threshold: f64,
    /// Total distinct cases evaluated.
    pub total_cases_analyzed: usize,
    /// Cases with `flake_score >= threshold` ordered descending by `flake_score`.
    pub flaky_cases: Vec<FlakyCaseStats>,
}

/// Computes deterministic historical flakiness statistics across a sliding window of runs.
///
/// Observations for each `(job_id, case_id)` are sorted chronologically by `(started_at_ms, run_id)`
/// and truncated to the most recent `window` executed (`Passed` / `Failed`) observations.
pub fn analyze_flaky_history(
    observations_by_case: &BTreeMap<(String, String), Vec<CaseRunObservation>>,
    window: usize,
    threshold: f64,
    quarantine: Option<&QuarantinePolicy>,
) -> Result<FlakyReport, EngineError> {
    if window == 0 || window > MAX_FLAKY_WINDOW {
        return Err(EngineError::new(format!(
            "Flaky analysis window must be in 1..={MAX_FLAKY_WINDOW} (got {window})"
        )));
    }
    if !threshold.is_finite() || !(0.0..=1.0).contains(&threshold) {
        return Err(EngineError::new(format!(
            "Flaky score threshold must be within 0.0..=1.0 (got {threshold})"
        )));
    }

    let mut total_cases_analyzed = 0usize;
    let mut flaky_cases = Vec::new();

    for ((job_id, case_id), raw_obs) in observations_by_case {
        let mut executed: Vec<&CaseRunObservation> = raw_obs
            .iter()
            .filter(|obs| matches!(obs.status, Status::Passed | Status::Failed))
            .collect();
        if executed.is_empty() {
            continue;
        }
        total_cases_analyzed += 1;

        executed.sort_by(|a, b| {
            a.started_at_ms
                .cmp(&b.started_at_ms)
                .then_with(|| a.run_id.cmp(&b.run_id))
        });
        let start = executed.len().saturating_sub(window);
        let slice = executed.get(start..).unwrap_or(&[]);

        let stats = compute_case_stats(job_id, case_id, slice, quarantine);
        if stats.flake_score >= threshold {
            flaky_cases.push(stats);
        }
    }

    flaky_cases.sort_by(|left, right| {
        right
            .flake_score
            .total_cmp(&left.flake_score)
            .then_with(|| left.job_id.cmp(&right.job_id))
            .then_with(|| left.case_id.cmp(&right.case_id))
    });

    Ok(FlakyReport {
        window,
        threshold,
        total_cases_analyzed,
        flaky_cases,
    })
}

fn compute_case_stats(
    job_id: &str,
    case_id: &str,
    slice: &[&CaseRunObservation],
    quarantine: Option<&QuarantinePolicy>,
) -> FlakyCaseStats {
    let sample_count = slice.len();
    let mut pass_count = 0usize;
    let mut fail_count = 0usize;
    let mut retry_pass_count = 0usize;
    let mut failure_breakdown: BTreeMap<FailureKind, usize> = BTreeMap::new();
    let mut duration_sum = 0u128;
    let mut duration_count = 0u128;

    for obs in slice {
        match obs.status {
            Status::Passed => {
                pass_count += 1;
                if obs.flaky || obs.attempt_count > 1 {
                    retry_pass_count += 1;
                }
            }
            Status::Failed => {
                fail_count += 1;
                let kind = obs.failure_kind.unwrap_or(FailureKind::Execution);
                *failure_breakdown.entry(kind).or_insert(0) += 1;
            }
            _ => {}
        }
        if let Some(ms) = obs.duration_ms {
            duration_sum += u128::from(ms);
            duration_count += 1;
        }
    }

    let mut oscillation_count = 0usize;
    let mut same_commit_flips = 0usize;
    let transitions = sample_count.saturating_sub(1);
    for pair in slice.windows(2) {
        let [prev, curr] = pair else {
            continue;
        };
        if prev.status != curr.status {
            oscillation_count += 1;
            let same_commit = prev.commit_sha.is_some() && prev.commit_sha == curr.commit_sha;
            let same_branch_only = prev.commit_sha.is_none()
                && curr.commit_sha.is_none()
                && prev.branch.is_some()
                && prev.branch == curr.branch;
            if same_commit || same_branch_only {
                same_commit_flips += 1;
            }
        }
    }

    let oscillation_rate = if transitions > 0 {
        oscillation_count as f64 / transitions as f64
    } else {
        0.0
    };
    let retry_success_rate = if sample_count > 0 {
        retry_pass_count as f64 / sample_count as f64
    } else {
        0.0
    };

    // Deterministic composite score in [0.0, 1.0]:
    // - Consistently passing (fail_count == 0 && retry_pass_count == 0) => 0.0
    // - Consistently failing (pass_count == 0) => 0.0 (deterministic breakage, not flaky)
    // - Mixed pass/fail or retry-recovered runs combine oscillation rate (55%),
    //   same-commit/branch instability boost (20%), and retry-recovery rate (25%),
    //   with a mild entropy floor when both passes and failures occur.
    let raw_score = if pass_count == 0 || (fail_count == 0 && retry_pass_count == 0) {
        0.0
    } else {
        let same_commit_rate = if transitions > 0 {
            same_commit_flips as f64 / transitions as f64
        } else {
            0.0
        };
        let p_fail = fail_count as f64 / sample_count as f64;
        // 4 * p * (1 - p) peaks at 1.0 when 50/50 pass/fail.
        let balance = 4.0 * p_fail * (1.0 - p_fail);
        let combined = 0.50 * oscillation_rate
            + 0.20 * same_commit_rate
            + 0.25 * retry_success_rate
            + 0.05 * balance;
        combined.clamp(0.0, 1.0)
    };
    // Round to 4 decimal places for deterministic JSON/CLI output across architectures.
    let flake_score = (raw_score * 10_000.0).round() / 10_000.0;

    let avg_duration_ms = duration_sum
        .checked_div(duration_count)
        .map(|avg| u64::try_from(avg).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let quarantine_reason = quarantine
        .and_then(|policy| policy.quarantine_reason(job_id, case_id))
        .map(str::to_owned);
    let quarantined = quarantine_reason.is_some();

    FlakyCaseStats {
        job_id: job_id.to_owned(),
        case_id: case_id.to_owned(),
        sample_count,
        pass_count,
        fail_count,
        retry_pass_count,
        oscillation_count,
        oscillation_rate: (oscillation_rate * 10_000.0).round() / 10_000.0,
        retry_success_rate: (retry_success_rate * 10_000.0).round() / 10_000.0,
        failure_breakdown,
        flake_score,
        avg_duration_ms,
        quarantined,
        quarantine_reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(
        run_id: &str,
        status: Status,
        flaky: bool,
        failure_kind: Option<FailureKind>,
        commit: Option<&str>,
        at_ms: u64,
    ) -> CaseRunObservation {
        CaseRunObservation {
            run_id: run_id.to_owned(),
            commit_sha: commit.map(str::to_owned),
            branch: Some("main".to_owned()),
            status,
            attempt_count: if flaky { 2 } else { 1 },
            flaky,
            failure_kind,
            duration_ms: Some(100),
            started_at_ms: at_ms,
        }
    }

    #[test]
    fn scores_synthetic_datasets_accurately_with_zero_for_stable_and_high_for_oscillating() {
        let mut data = BTreeMap::new();

        // 1. Always passing -> score 0.0 (excluded above threshold).
        data.insert(
            ("unit".into(), "stable_pass".into()),
            (1..=10)
                .map(|i| {
                    obs(
                        &format!("r{i}"),
                        Status::Passed,
                        false,
                        None,
                        Some("abc"),
                        i * 10,
                    )
                })
                .collect(),
        );

        // 2. Always failing -> score 0.0 (deterministic bug, not flaky).
        data.insert(
            ("unit".into(), "always_broken".into()),
            (1..=10)
                .map(|i| {
                    obs(
                        &format!("r{i}"),
                        Status::Failed,
                        false,
                        Some(FailureKind::Assertion),
                        Some("abc"),
                        i * 10,
                    )
                })
                .collect(),
        );

        // 3. Alternating Pass <-> Fail on the exact same commit -> high FlakeScore (> 0.7).
        data.insert(
            ("e2e".into(), "oscillating_timeout".into()),
            (1..=10)
                .map(|i| {
                    if i % 2 == 0 {
                        obs(
                            &format!("r{i}"),
                            Status::Passed,
                            false,
                            None,
                            Some("sha1"),
                            i * 10,
                        )
                    } else {
                        obs(
                            &format!("r{i}"),
                            Status::Failed,
                            false,
                            Some(FailureKind::Timeout),
                            Some("sha1"),
                            i * 10,
                        )
                    }
                })
                .collect(),
        );

        // 4. Passes via retry on every run -> moderate FlakeScore (0.25).
        data.insert(
            ("e2e".into(), "retry_recovered".into()),
            (1..=8)
                .map(|i| {
                    obs(
                        &format!("r{i}"),
                        Status::Passed,
                        true,
                        None,
                        Some("sha2"),
                        i * 10,
                    )
                })
                .collect(),
        );

        let quarantine = QuarantinePolicy::parse_toml(
            r#"
schema_version = 1
[[cases]]
job_id = "e2e"
case_id = "oscillating_timeout"
reason = "Tracking issue #42"
"#,
        )
        .unwrap();

        let report = analyze_flaky_history(&data, 20, 0.15, Some(&quarantine)).unwrap();
        assert_eq!(report.total_cases_analyzed, 4);
        assert_eq!(report.flaky_cases.len(), 2);

        let top = &report.flaky_cases[0];
        assert_eq!(top.case_id, "oscillating_timeout");
        assert!(top.flake_score >= 0.70, "got {}", top.flake_score);
        assert_eq!(top.oscillation_count, 9);
        assert_eq!(top.failure_breakdown.get(&FailureKind::Timeout), Some(&5));
        assert!(top.quarantined);
        assert_eq!(top.quarantine_reason.as_deref(), Some("Tracking issue #42"));

        let second = &report.flaky_cases[1];
        assert_eq!(second.case_id, "retry_recovered");
        assert!((second.flake_score - 0.25).abs() < 0.001);
        assert!(!second.quarantined);

        // Bounds validation.
        assert!(analyze_flaky_history(&data, 0, 0.15, None).is_err());
        assert!(analyze_flaky_history(&data, MAX_FLAKY_WINDOW + 1, 0.15, None).is_err());
        assert!(analyze_flaky_history(&data, 20, 1.5, None).is_err());
    }
}
