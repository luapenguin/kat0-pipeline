// SPDX-License-Identifier: AGPL-3.0-only

//! Layer 1 domain types and pure diff computation for persisted pipeline run history.

use std::collections::BTreeMap;

use kat0_pipeline_protocol::model::{FailureKind, JobOrigin, RunSummary, SkipReason, Status};
use serde::{Deserialize, Serialize};

use crate::{ArtifactDescriptor, SecretAuditRecord};

/// High-level metadata recorded for a single persisted pipeline run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRecord {
    /// Unique run identifier (e.g., `run-1732890000123`).
    pub run_id: String,
    /// Run start timestamp in UNIX milliseconds.
    pub started_at_ms: u64,
    /// Total elapsed duration in milliseconds.
    pub duration_ms: u64,
    /// Overall terminal status of the run.
    pub status: Status,
    /// Pipeline title from [`kat0_pipeline_protocol::model::Definition`].
    pub title: String,
    /// Pipeline description.
    pub description: String,
    /// Optional Git commit SHA captured when the run started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_sha: Option<String>,
    /// Optional Git branch captured when the run started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    /// Execution trigger (e.g., `"exec"`, `"run"`).
    pub trigger: String,
    /// Optional path to the persisted `snapshot.json` file on disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_path: Option<String>,
    /// Optional parent run ID when triggered via `--rerun-failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_run_id: Option<String>,
    /// Verified protocol run summary counters.
    pub summary: RunSummary,
}

/// Persisted execution record for a single job within a run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRunRecord {
    /// Job identifier.
    pub job_id: String,
    /// Display title.
    pub title: String,
    /// Whether this job represents tests (`is_test`).
    pub is_test: bool,
    /// Terminal job status.
    pub status: Status,
    /// Start offset in milliseconds since run start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_ms: Option<u64>,
    /// Execution duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Number of attempts executed (`>= 1`).
    pub attempt_count: u16,
    /// `true` when the job passed after retrying a failure.
    pub flaky: bool,
    /// Optional failure classification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_kind: Option<FailureKind>,
    /// Optional structured skip reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<SkipReason>,
    /// Static or auditable dynamic expansion provenance for this job.
    #[serde(default, skip_serializing_if = "JobOrigin::is_static")]
    pub origin: JobOrigin,
}

/// Persisted execution record for a single test case within a job run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseRunRecord {
    /// Owning job identifier.
    pub job_id: String,
    /// Case identifier.
    pub case_id: String,
    /// Display title.
    pub title: String,
    /// Terminal case status.
    pub status: Status,
    /// Start offset in milliseconds since run start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_ms: Option<u64>,
    /// Execution duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Number of attempts executed (`>= 1`).
    pub attempt_count: u16,
    /// `true` when the case passed after retrying a failure.
    pub flaky: bool,
    /// Optional failure classification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_kind: Option<FailureKind>,
    /// Optional structured skip reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<SkipReason>,
}

/// Complete detail view returned by `history show <run_id>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunDetail {
    /// Top-level run metadata and summary.
    pub run: RunRecord,
    /// Job execution rows.
    pub jobs: Vec<JobRunRecord>,
    /// Case execution rows.
    pub cases: Vec<CaseRunRecord>,
    /// CAS artifact descriptors recorded for this run.
    pub artifacts: Vec<ArtifactDescriptor>,
    /// Name-only secret access audit log for this run (never contains values).
    pub secret_audits: Vec<SecretAuditRecord>,
}

/// Query filter for `history list`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryFilter {
    /// Maximum number of runs to return (clamped to `1..=MAX_HISTORY_QUERY_LIMIT`).
    pub limit: Option<usize>,
    /// Optional terminal status filter (e.g., `Status::Failed`).
    pub status: Option<Status>,
}

/// Status transition detected between two historical runs for a case or job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseStatusChange {
    /// Owning job identifier.
    pub job_id: String,
    /// Case identifier (or job identifier when the job has no nested cases).
    pub case_id: String,
    /// Status in baseline run A (absent if newly added in run B).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Status>,
    /// Status in comparison run B (absent if removed in run B).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Status>,
}

/// Duration delta between two runs for a matching job or case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurationDelta {
    /// Owning job identifier.
    pub job_id: String,
    /// Case identifier (or job identifier when compared at job level).
    pub case_id: String,
    /// Baseline duration in milliseconds.
    pub before_ms: u64,
    /// Comparison duration in milliseconds.
    pub after_ms: u64,
    /// Signed difference (`after_ms - before_ms`).
    pub delta_ms: i64,
}

/// Structured comparison between two historical runs (`history diff <run_a> <run_b>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryDiff {
    /// Baseline run identifier.
    pub run_a: String,
    /// Comparison run identifier.
    pub run_b: String,
    /// Overall run status in A.
    pub status_a: Status,
    /// Overall run status in B.
    pub status_b: Status,
    /// Signed overall run duration delta (`run_b.duration_ms - run_a.duration_ms`).
    pub total_duration_delta_ms: i64,
    /// Items that regressed (`Passed` -> `Failed`/`Cancelled`, or new failures).
    pub regressions: Vec<CaseStatusChange>,
    /// Items that recovered (`Failed`/`Cancelled` -> `Passed`).
    pub fixes: Vec<CaseStatusChange>,
    /// Other status changes (e.g., newly added passing or skipped changes).
    pub other_changes: Vec<CaseStatusChange>,
    /// Largest absolute duration shifts between runs (ordered descending by `|delta_ms|`).
    pub duration_deltas: Vec<DurationDelta>,
}

/// Computes a deterministic [`HistoryDiff`] comparing baseline `run_a` against `run_b`.
pub fn compute_history_diff(a: &RunDetail, b: &RunDetail) -> HistoryDiff {
    let items_a = collect_comparable_items(a);
    let items_b = collect_comparable_items(b);

    let mut regressions = Vec::new();
    let mut fixes = Vec::new();
    let mut other_changes = Vec::new();
    let mut duration_deltas = Vec::new();

    for (key, &(status_b, dur_b)) in &items_b {
        match items_a.get(key) {
            Some(&(status_a, dur_a)) => {
                if status_a != status_b {
                    let change = CaseStatusChange {
                        job_id: key.0.clone(),
                        case_id: key.1.clone(),
                        before: Some(status_a),
                        after: Some(status_b),
                    };
                    if status_a == Status::Passed
                        && matches!(status_b, Status::Failed | Status::Cancelled)
                    {
                        regressions.push(change);
                    } else if matches!(status_a, Status::Failed | Status::Cancelled)
                        && status_b == Status::Passed
                    {
                        fixes.push(change);
                    } else {
                        other_changes.push(change);
                    }
                }
                if let (Some(before_ms), Some(after_ms)) = (dur_a, dur_b) {
                    let delta_ms = (after_ms as i128 - before_ms as i128)
                        .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                        as i64;
                    if delta_ms != 0 {
                        duration_deltas.push(DurationDelta {
                            job_id: key.0.clone(),
                            case_id: key.1.clone(),
                            before_ms,
                            after_ms,
                            delta_ms,
                        });
                    }
                }
            }
            None => {
                let change = CaseStatusChange {
                    job_id: key.0.clone(),
                    case_id: key.1.clone(),
                    before: None,
                    after: Some(status_b),
                };
                if matches!(status_b, Status::Failed | Status::Cancelled) {
                    regressions.push(change);
                } else {
                    other_changes.push(change);
                }
            }
        }
    }

    for (key, &(status_a, _)) in &items_a {
        if !items_b.contains_key(key) {
            other_changes.push(CaseStatusChange {
                job_id: key.0.clone(),
                case_id: key.1.clone(),
                before: Some(status_a),
                after: None,
            });
        }
    }

    duration_deltas.sort_by(|left, right| {
        right
            .delta_ms
            .unsigned_abs()
            .cmp(&left.delta_ms.unsigned_abs())
            .then_with(|| left.job_id.cmp(&right.job_id))
            .then_with(|| left.case_id.cmp(&right.case_id))
    });

    let total_duration_delta_ms = (b.run.duration_ms as i128 - a.run.duration_ms as i128)
        .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;

    HistoryDiff {
        run_a: a.run.run_id.clone(),
        run_b: b.run.run_id.clone(),
        status_a: a.run.status,
        status_b: b.run.status,
        total_duration_delta_ms,
        regressions,
        fixes,
        other_changes,
        duration_deltas,
    }
}

fn collect_comparable_items(
    detail: &RunDetail,
) -> BTreeMap<(String, String), (Status, Option<u64>)> {
    let mut map = BTreeMap::new();
    let mut jobs_with_cases = std::collections::BTreeSet::new();
    for case in &detail.cases {
        jobs_with_cases.insert(case.job_id.as_str());
        map.insert(
            (case.job_id.clone(), case.case_id.clone()),
            (case.status, case.duration_ms),
        );
    }
    for job in &detail.jobs {
        if !jobs_with_cases.contains(job.job_id.as_str()) {
            map.insert(
                (job.job_id.clone(), job.job_id.clone()),
                (job.status, job.duration_ms),
            );
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_detail(
        run_id: &str,
        status: Status,
        duration_ms: u64,
        cases: Vec<CaseRunRecord>,
    ) -> RunDetail {
        RunDetail {
            run: RunRecord {
                run_id: run_id.into(),
                started_at_ms: 1_000,
                duration_ms,
                status,
                title: "CI".into(),
                description: "Test".into(),
                git_sha: None,
                git_branch: None,
                trigger: "exec".into(),
                snapshot_path: None,
                parent_run_id: None,
                summary: RunSummary {
                    cases_total: cases.len(),
                    cases_passed: cases.iter().filter(|c| c.status == Status::Passed).count(),
                    cases_failed: cases.iter().filter(|c| c.status == Status::Failed).count(),
                    cases_skipped: 0,
                    cases_cancelled: 0,
                    cases_flaky: 0,
                    retries_total: 0,
                    jobs_skipped: 0,
                    duration_ms,
                },
            },
            jobs: Vec::new(),
            cases,
            artifacts: Vec::new(),
            secret_audits: Vec::new(),
        }
    }

    fn case_rec(job: &str, id: &str, status: Status, dur: u64) -> CaseRunRecord {
        CaseRunRecord {
            job_id: job.into(),
            case_id: id.into(),
            title: id.into(),
            status,
            started_ms: Some(0),
            duration_ms: Some(dur),
            attempt_count: 1,
            flaky: false,
            failure_kind: (status == Status::Failed).then_some(FailureKind::Assertion),
            skip_reason: None,
        }
    }

    #[test]
    fn computes_regressions_fixes_and_duration_deltas() {
        let a = dummy_detail(
            "run-1",
            Status::Failed,
            500,
            vec![
                case_rec("api", "auth", Status::Passed, 100),
                case_rec("api", "billing", Status::Failed, 200),
            ],
        );
        let b = dummy_detail(
            "run-2",
            Status::Failed,
            750,
            vec![
                case_rec("api", "auth", Status::Failed, 350),
                case_rec("api", "billing", Status::Passed, 150),
            ],
        );

        let diff = compute_history_diff(&a, &b);
        assert_eq!(diff.total_duration_delta_ms, 250);
        assert_eq!(diff.regressions.len(), 1);
        assert_eq!(diff.regressions[0].case_id, "auth");
        assert_eq!(diff.fixes.len(), 1);
        assert_eq!(diff.fixes[0].case_id, "billing");
        assert_eq!(diff.duration_deltas[0].case_id, "auth");
        assert_eq!(diff.duration_deltas[0].delta_ms, 250);
    }
}
