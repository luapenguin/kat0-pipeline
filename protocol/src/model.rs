// SPDX-License-Identifier: AGPL-3.0-only

//! Core domain model for pipeline definitions, execution states, and snapshots.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde::{Deserialize, Serialize};

use crate::{
    limits::{
        MAX_CASES_PER_JOB, MAX_COLUMNS, MAX_DIAGNOSTIC_CAUSE_BYTES, MAX_DIAGNOSTIC_FIX_BYTES,
        MAX_DIAGNOSTIC_RERUN_BYTES, MAX_DIAGNOSTIC_SUMMARY_BYTES, MAX_DIAGNOSTICS_PER_RUN,
        MAX_GIT_SHA_BYTES, MAX_ID_BYTES, MAX_JOBS, MAX_MATRIX_AXES, MAX_MATRIX_KEY_BYTES,
        MAX_MATRIX_VALUE_BYTES, MAX_PREFLIGHT_SUMMARY_FAILURES, MAX_SOURCE_FILE_BYTES,
        MAX_STEPS_PER_CONTAINER, MAX_SUGGESTED_FIXES, MAX_TOTAL_CASES, MAX_TOTAL_STEPS,
    },
    v2::{WireError, validate_snapshot},
};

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

    /// Transitions [`Status::Pending`] to [`Status::Skipped`], leaving other statuses unchanged.
    pub fn skip_if_pending(&mut self) {
        if *self == Self::Pending {
            *self = Self::Skipped;
        }
    }
}

/// The flow's presentation order and dependencies, supplied by its caller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    /// Display title for the pipeline run.
    pub title: String,
    /// Short human-readable description shown below the title.
    pub description: String,
    /// Ordered stage columns rendered left-to-right.
    pub columns: Vec<Column>,
}

/// A stage column grouping one or more [`Job`] nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Column {
    /// Stage display heading.
    pub title: String,
    /// Jobs belonging to this stage.
    pub jobs: Vec<Job>,
}

/// Provenance of a [`Job`] node within a pipeline [`Definition`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[non_exhaustive]
pub enum JobOrigin {
    /// Job declared statically before the pipeline run began (default).
    #[default]
    Static,
    /// Job expanded dynamically at runtime from a static parent job's validated output.
    Dynamic {
        /// Identifier of the static parent job whose output triggered this expansion.
        parent_job_id: String,
        /// Lowercase 64-hex SHA-256 digest of the canonical payload that triggered this expansion.
        payload_sha256: String,
    },
}

impl JobOrigin {
    /// Returns `true` when this job was declared statically.
    pub fn is_static(&self) -> bool {
        matches!(self, Self::Static)
    }

    /// Returns `true` when this job was expanded dynamically at runtime.
    pub fn is_dynamic(&self) -> bool {
        matches!(self, Self::Dynamic { .. })
    }
}

/// A single node within a pipeline stage column.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    /// Unique ASCII identifier (`[A-Za-z0-9_-]`).
    pub id: String,
    /// Display title rendered on the job card.
    pub title: String,
    /// Whether the job belongs in the Jobs, Failed Jobs and Tests views.
    pub is_test: bool,
    /// Job IDs from earlier stages that this job depends on.
    pub dependencies: Vec<String>,
    /// Optional direct steps belonging to this job.
    #[serde(default)]
    pub steps: Vec<Step>,
    /// Optional nested test cases belonging to this job.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cases: Vec<Case>,
    /// Optional logical matrix group identifier shared by jobs expanded from one matrix template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matrix_group: Option<String>,
    /// Optional matrix axis key/value assignments for jobs expanded from a matrix.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub matrix_values: BTreeMap<String, String>,
    /// Provenance metadata (`static` by default; `dynamic` for runtime-expanded branches).
    #[serde(default, skip_serializing_if = "JobOrigin::is_static")]
    pub origin: JobOrigin,
}

/// A nested test case belonging to a [`Job`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    /// Unique ASCII identifier within its parent job.
    pub id: String,
    /// Display title for the test case.
    pub title: String,
    /// Steps recorded inside this test case.
    #[serde(default)]
    pub steps: Vec<Step>,
}

/// An atomic execution step within a [`Job`] or [`Case`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Unique ASCII identifier within its parent job or case.
    pub id: String,
    /// Display title for the step.
    pub title: String,
}

impl Definition {
    /// Iterates over every [`Job`] in column-then-job definition order.
    pub fn jobs(&self) -> impl Iterator<Item = &Job> {
        self.columns.iter().flat_map(|column| &column.jobs)
    }

    /// Number of test items shown in the Tests tab: counts individual cases when present,
    /// skipping empty test-job containers (`cases` and `steps` both empty) when the pipeline
    /// declares nested cases, or counting one entry per test job in flat job-only suites.
    pub fn test_case_count(&self) -> usize {
        let has_nested_cases = self.jobs().any(|job| job.is_test && !job.cases.is_empty());
        self.jobs()
            .filter(|job| job.is_test)
            .map(|job| {
                if !job.cases.is_empty() {
                    job.cases.len()
                } else if has_nested_cases && job.steps.is_empty() {
                    0
                } else {
                    1
                }
            })
            .sum()
    }

    /// Validates stage structure, quotas, unique ASCII identifiers, and acyclic stage-ordered dependencies.
    pub fn validate(&self) -> Result<(), DefinitionError> {
        if self.columns.is_empty() || self.columns.iter().any(|column| column.jobs.is_empty()) {
            return Err(DefinitionError(
                "Pipeline definition requires at least one column with jobs".into(),
            ));
        }
        if self.columns.len() > MAX_COLUMNS {
            return Err(DefinitionError(format!(
                "Pipeline definition exceeds maximum of {MAX_COLUMNS} columns"
            )));
        }
        let mut job_columns = BTreeMap::new();
        let mut job_is_static = BTreeMap::new();
        let mut total_cases = 0usize;
        let mut total_steps = 0usize;
        for (index, column) in self.columns.iter().enumerate() {
            for job in &column.jobs {
                if !valid_id(&job.id) || job_columns.insert(job.id.as_str(), index).is_some() {
                    return Err(DefinitionError(format!(
                        "Invalid or duplicate job ID: {:?}",
                        job.id
                    )));
                }
                job_is_static.insert(job.id.as_str(), job.origin.is_static());
                if job_columns.len() > MAX_JOBS {
                    return Err(DefinitionError(format!(
                        "Pipeline definition exceeds maximum of {MAX_JOBS} jobs"
                    )));
                }
                validate_matrix_metadata(&job.id, job.matrix_group.as_deref(), &job.matrix_values)?;
                validate_step_ids(&job.id, &job.steps)?;
                total_steps = total_steps.saturating_add(job.steps.len());
                if total_steps > MAX_TOTAL_STEPS {
                    return Err(DefinitionError(format!(
                        "Pipeline definition exceeds maximum of {MAX_TOTAL_STEPS} total steps"
                    )));
                }
                if job.cases.len() > MAX_CASES_PER_JOB {
                    return Err(DefinitionError(format!(
                        "Job {:?} exceeds maximum of {MAX_CASES_PER_JOB} cases",
                        job.id
                    )));
                }
                total_cases = total_cases.saturating_add(job.cases.len());
                if total_cases > MAX_TOTAL_CASES {
                    return Err(DefinitionError(format!(
                        "Pipeline definition exceeds maximum of {MAX_TOTAL_CASES} total cases"
                    )));
                }
                let mut case_ids = BTreeSet::new();
                for case in &job.cases {
                    if !valid_id(&case.id) || !case_ids.insert(case.id.as_str()) {
                        return Err(DefinitionError(format!(
                            "Invalid or duplicate case ID in {:?}: {:?}",
                            job.id, case.id
                        )));
                    }
                    validate_step_ids(&case.id, &case.steps)?;
                    total_steps = total_steps.saturating_add(case.steps.len());
                    if total_steps > MAX_TOTAL_STEPS {
                        return Err(DefinitionError(format!(
                            "Pipeline definition exceeds maximum of {MAX_TOTAL_STEPS} total steps"
                        )));
                    }
                }
            }
        }
        for (index, column) in self.columns.iter().enumerate() {
            for job in &column.jobs {
                if let JobOrigin::Dynamic {
                    parent_job_id,
                    payload_sha256,
                } = &job.origin
                {
                    if !valid_id(parent_job_id) || !valid_sha256_hex(payload_sha256) {
                        return Err(DefinitionError(format!(
                            "Invalid dynamic origin metadata on job {:?}",
                            job.id
                        )));
                    }
                    let Some(&parent_col) = job_columns.get(parent_job_id.as_str()) else {
                        return Err(DefinitionError(format!(
                            "Dynamic job {:?} references unknown parent_job_id {:?}",
                            job.id, parent_job_id
                        )));
                    };
                    if parent_col >= index {
                        return Err(DefinitionError(format!(
                            "Dynamic job {:?} must appear in a later stage than parent_job_id {:?}",
                            job.id, parent_job_id
                        )));
                    }
                    if !job_is_static
                        .get(parent_job_id.as_str())
                        .copied()
                        .unwrap_or(false)
                    {
                        return Err(DefinitionError(format!(
                            "Dynamic job {:?} exceeds maximum dynamic expansion depth (parent {:?} is itself dynamic)",
                            job.id, parent_job_id
                        )));
                    }
                }
                let mut seen = BTreeSet::new();
                for dependency in &job.dependencies {
                    if !seen.insert(dependency)
                        || !job_columns
                            .get(dependency.as_str())
                            .is_some_and(|&source| source < index)
                    {
                        return Err(DefinitionError(format!(
                            "Dependency {:?} of {:?} must refer uniquely to a job in an earlier stage",
                            dependency, job.id
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns `true` when `next` is identical to `self` or a strictly monotonic (append-only)
    /// dynamic extension of `self` where all original columns and jobs remain unchanged.
    pub fn is_monotonic_extension(&self, next: &Self) -> bool {
        if self.title != next.title
            || self.description != next.description
            || next.columns.len() < self.columns.len()
        {
            return false;
        }
        for (orig_col, next_col) in self.columns.iter().zip(&next.columns) {
            if orig_col.title != next_col.title || next_col.jobs.len() < orig_col.jobs.len() {
                return false;
            }
            if next_col.jobs[..orig_col.jobs.len()] != orig_col.jobs[..] {
                return false;
            }
            if next_col.jobs[orig_col.jobs.len()..]
                .iter()
                .any(|job| !job.origin.is_dynamic())
            {
                return false;
            }
        }
        for extra_col in &next.columns[self.columns.len()..] {
            if extra_col.jobs.iter().any(|job| !job.origin.is_dynamic()) {
                return false;
            }
        }
        next.validate().is_ok()
    }
}

pub(crate) fn valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_step_ids(owner: &str, steps: &[Step]) -> Result<(), DefinitionError> {
    if steps.len() > MAX_STEPS_PER_CONTAINER {
        return Err(DefinitionError(format!(
            "Container {owner:?} exceeds maximum of {MAX_STEPS_PER_CONTAINER} steps"
        )));
    }
    let mut step_ids = BTreeSet::new();
    for step in steps {
        if !valid_id(&step.id) || !step_ids.insert(step.id.as_str()) {
            return Err(DefinitionError(format!(
                "Invalid or duplicate step ID in {:?}: {:?}",
                owner, step.id
            )));
        }
    }
    Ok(())
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn validate_matrix_metadata(
    job_id: &str,
    matrix_group: Option<&str>,
    matrix_values: &BTreeMap<String, String>,
) -> Result<(), DefinitionError> {
    if let Some(group) = matrix_group
        && (!valid_id(group) || group.len() > MAX_ID_BYTES)
    {
        return Err(DefinitionError(format!(
            "Invalid matrix_group {group:?} on job {job_id:?}"
        )));
    }
    if matrix_values.len() > MAX_MATRIX_AXES {
        return Err(DefinitionError(format!(
            "Job {job_id:?} exceeds maximum of {MAX_MATRIX_AXES} matrix axes"
        )));
    }
    for (key, value) in matrix_values {
        if !valid_id(key) || key.len() > MAX_MATRIX_KEY_BYTES {
            return Err(DefinitionError(format!(
                "Invalid matrix axis key {key:?} on job {job_id:?}"
            )));
        }
        if value.trim().is_empty()
            || value.len() > MAX_MATRIX_VALUE_BYTES
            || value.chars().any(char::is_control)
        {
            return Err(DefinitionError(format!(
                "Invalid matrix axis value for {key:?} on job {job_id:?}"
            )));
        }
    }
    Ok(())
}

/// Error returned when a [`Definition`] violates structural, ID, or dependency invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionError(String);

impl fmt::Display for DefinitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for DefinitionError {}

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

/// Archived outcome of a prior failed attempt before a retry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptRecord {
    /// 1-based attempt number (`1..=MAX_RETRIES_PER_ITEM`).
    pub attempt: u16,
    /// Terminal status of the prior attempt (always [`Status::Failed`]).
    pub status: Status,
    /// Start timestamp in milliseconds since run start.
    pub started_ms: u64,
    /// Execution duration of this attempt in milliseconds.
    pub duration_ms: u64,
    /// Optional typed failure classification recorded for this attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<FailureKind>,
}

/// Status and monotonic timing record for a single job, case, or step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    /// Current status of the item.
    pub status: Status,
    /// Start timestamp in milliseconds since run start, when started.
    pub started_ms: Option<u64>,
    /// Final duration in milliseconds, when finished.
    pub duration_ms: Option<u64>,
    /// 1-based current attempt number when retried (`None` or `Some(1)` for single-attempt rows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u16>,
    /// Chronological archive of prior failed attempts before retries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<AttemptRecord>,
    /// Optional structured reason when [`Self::status`] is [`Status::Skipped`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<SkipReason>,
}

impl Row {
    /// Constructs a pending row with no timestamps.
    pub fn pending() -> Self {
        Self {
            status: Status::Pending,
            started_ms: None,
            duration_ms: None,
            attempt: None,
            attempts: Vec::new(),
            skip_reason: None,
        }
    }

    /// Constructs a running row starting at `started_ms`.
    pub fn running(started_ms: u64) -> Self {
        Self {
            status: Status::Running,
            started_ms: Some(started_ms),
            duration_ms: None,
            attempt: None,
            attempts: Vec::new(),
            skip_reason: None,
        }
    }

    /// Constructs a completed row with explicit terminal status and timing.
    pub fn completed(status: Status, started_ms: u64, duration_ms: u64) -> Self {
        Self {
            status,
            started_ms: Some(started_ms),
            duration_ms: Some(duration_ms),
            attempt: None,
            attempts: Vec::new(),
            skip_reason: None,
        }
    }

    /// Constructs a skipped row with an optional structured [`SkipReason`].
    pub fn skipped(reason: Option<SkipReason>) -> Self {
        Self {
            status: Status::Skipped,
            started_ms: None,
            duration_ms: None,
            attempt: None,
            attempts: Vec::new(),
            skip_reason: reason,
        }
    }

    /// Returns the 1-based current attempt number (`1` when not retried).
    pub fn current_attempt(&self) -> u16 {
        self.attempt.unwrap_or(1)
    }

    /// Returns the number of retry attempts executed after the initial attempt.
    pub fn retry_count(&self) -> usize {
        self.attempts.len()
    }

    /// Returns `true` when the item failed at least once and eventually passed on a retry.
    pub fn is_flaky(&self) -> bool {
        self.status == Status::Passed && !self.attempts.is_empty()
    }

    /// Computes the live duration at `elapsed_ms` while running, or returns `duration_ms` once completed.
    pub fn duration_at(&self, elapsed_ms: u64) -> Option<u64> {
        if self.status == Status::Running {
            self.started_ms
                .map(|start| elapsed_ms.saturating_sub(start))
        } else {
            self.duration_ms
        }
    }
}

/// Recorded execution state for a single [`Case`] and its steps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseState {
    /// Status and timing for the case itself.
    pub row: Row,
    /// Status and timing rows keyed by step ID.
    #[serde(default)]
    pub steps: BTreeMap<String, Row>,
}

/// Recorded execution state for a single [`Job`], its direct steps, and nested cases.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobState {
    /// Status and timing for the job itself.
    pub row: Row,
    /// Status and timing rows keyed by direct step ID.
    #[serde(default)]
    pub steps: BTreeMap<String, Row>,
    /// Nested case states keyed by case ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cases: BTreeMap<String, CaseState>,
}

impl JobState {
    pub(crate) fn pending_for(job: &Job) -> Self {
        let steps = job
            .steps
            .iter()
            .map(|step| (step.id.clone(), Row::pending()))
            .collect();
        let cases = job
            .cases
            .iter()
            .map(|case| {
                let case_steps = case
                    .steps
                    .iter()
                    .map(|step| (step.id.clone(), Row::pending()))
                    .collect();
                (
                    case.id.clone(),
                    CaseState {
                        row: Row::pending(),
                        steps: case_steps,
                    },
                )
            })
            .collect();
        Self {
            row: Row::pending(),
            steps,
            cases,
        }
    }
}

/// Aggregate test counts derived from a [`Snapshot`], separating individual test cases from
/// skipped empty test jobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunSummary {
    /// Total number of test cases (including executed case-less test jobs).
    pub cases_total: usize,
    /// Number of test cases that passed (including flaky cases that passed on retry).
    pub cases_passed: usize,
    /// Number of test cases that failed.
    pub cases_failed: usize,
    /// Number of test cases that were skipped.
    pub cases_skipped: usize,
    /// Number of test cases that were cancelled.
    #[serde(default)]
    pub cases_cancelled: usize,
    /// Number of test cases that failed at least once before passing on a retry.
    #[serde(default)]
    pub cases_flaky: usize,
    /// Total retry attempts recorded across all jobs, cases, and steps.
    #[serde(default)]
    pub retries_total: usize,
    /// Number of empty test jobs (without cases or steps) that were skipped.
    pub jobs_skipped: usize,
    /// Elapsed run duration in milliseconds.
    pub duration_ms: u64,
}

/// Bounded metadata for an evidence attachment (such as a screenshot or visual diff)
/// associated with a job, case, or step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    /// Display label rendered in the report UI.
    pub label: String,
    /// Allowlisted MIME type (e.g. `image/png`, `image/webp`, `image/jpeg`, `text/plain`, `application/json`).
    pub mime_type: String,
    /// Safe relative POSIX path without `..`, leading `/`, drive prefixes, or URL schemes.
    pub path: String,
}

/// Attachment entry bound to a specific job, optional case, and optional step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentRecord {
    /// Parent job identifier.
    pub job_id: String,
    /// Optional parent case identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    /// Optional step identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    /// Validated attachment metadata.
    pub attachment: Attachment,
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

/// Actionable, redacted diagnostic hint explaining a failure, its probable root cause, and fixes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticHint {
    /// Failing job identifier this diagnostic belongs to.
    pub job_id: String,
    /// Optional failing nested case identifier within `job_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    /// Optional failing step identifier within `job_id` (or `case_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    /// Stable machine-readable diagnostic rule code (ASCII `[A-Za-z0-9_-]`, `1..=MAX_ID_BYTES`).
    pub code: String,
    /// Root-cause / historical classification of the failure.
    pub origin: FailureOrigin,
    /// Concise one-line summary of what failed (`1..=MAX_DIAGNOSTIC_SUMMARY_BYTES`).
    pub summary: String,
    /// Probable root-cause explanation (`1..=MAX_DIAGNOSTIC_CAUSE_BYTES`).
    pub probable_cause: String,
    /// Bounded ordered list of concrete remediation steps (`<= MAX_SUGGESTED_FIXES`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_fixes: Vec<String>,
    /// Optional exact command to re-run the failing scope (`1..=MAX_DIAGNOSTIC_RERUN_BYTES`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rerun_command: Option<String>,
    /// Optional Git commit SHA of the most recent passing run for this item (`1..=MAX_GIT_SHA_BYTES` ASCII hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_passed_git_sha: Option<String>,
    /// Optional repository-relative POSIX source file where the failure originated (`1..=MAX_SOURCE_FILE_BYTES`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    /// Optional 1-based line number within [`Self::source_file`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_line: Option<u32>,
}

impl DiagnosticHint {
    /// Validates identifiers, UTF-8 byte ceilings, control characters, source location, and fix list bounds.
    pub fn validate(&self) -> Result<(), WireError> {
        if !valid_id(&self.job_id) {
            return Err(WireError::new(format!(
                "Invalid diagnostic job_id {:?}",
                self.job_id
            )));
        }
        if let Some(case_id) = &self.case_id
            && !valid_id(case_id)
        {
            return Err(WireError::new(format!(
                "Invalid diagnostic case_id {case_id:?}"
            )));
        }
        if let Some(step_id) = &self.step_id
            && !valid_id(step_id)
        {
            return Err(WireError::new(format!(
                "Invalid diagnostic step_id {step_id:?}"
            )));
        }
        if !valid_id(&self.code) {
            return Err(WireError::new(format!(
                "Invalid diagnostic code {:?}",
                self.code
            )));
        }
        validate_diagnostic_text("summary", &self.summary, MAX_DIAGNOSTIC_SUMMARY_BYTES)?;
        validate_diagnostic_text(
            "probable_cause",
            &self.probable_cause,
            MAX_DIAGNOSTIC_CAUSE_BYTES,
        )?;
        if self.suggested_fixes.len() > MAX_SUGGESTED_FIXES {
            return Err(WireError::new(format!(
                "Diagnostic exceeds maximum of {MAX_SUGGESTED_FIXES} suggested fixes"
            )));
        }
        for fix in &self.suggested_fixes {
            validate_diagnostic_text("suggested_fix", fix, MAX_DIAGNOSTIC_FIX_BYTES)?;
        }
        if let Some(cmd) = &self.rerun_command {
            validate_diagnostic_text("rerun_command", cmd, MAX_DIAGNOSTIC_RERUN_BYTES)?;
        }
        if let Some(sha) = &self.last_passed_git_sha {
            validate_diagnostic_git_sha(sha)?;
        }
        if let Some(path) = &self.source_file {
            validate_diagnostic_source_file(path)?;
        }
        if let Some(line) = self.source_line {
            if line == 0 {
                return Err(WireError::new("Diagnostic source_line must be at least 1"));
            }
            if self.source_file.is_none() {
                return Err(WireError::new(
                    "Diagnostic source_line requires source_file to be set",
                ));
            }
        }
        Ok(())
    }
}

fn validate_diagnostic_git_sha(sha: &str) -> Result<(), WireError> {
    if sha.is_empty()
        || sha.len() > MAX_GIT_SHA_BYTES
        || !sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(WireError::new(format!(
            "Diagnostic last_passed_git_sha must be 1..={MAX_GIT_SHA_BYTES} ASCII hex characters"
        )));
    }
    Ok(())
}

fn validate_diagnostic_source_file(path: &str) -> Result<(), WireError> {
    if path.is_empty()
        || path.len() > MAX_SOURCE_FILE_BYTES
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.chars().any(char::is_control)
    {
        return Err(WireError::new(format!(
            "Diagnostic source_file must be a safe relative POSIX path up to {MAX_SOURCE_FILE_BYTES} bytes"
        )));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(WireError::new(
                "Diagnostic source_file must not contain empty, '.', or '..' segments",
            ));
        }
    }
    Ok(())
}

fn validate_diagnostic_text(field: &str, text: &str, max_bytes: usize) -> Result<(), WireError> {
    if text.trim().is_empty() {
        return Err(WireError::new(format!(
            "Diagnostic {field} must not be empty"
        )));
    }
    if text.len() > max_bytes {
        return Err(WireError::new(format!(
            "Diagnostic {field} exceeds maximum of {max_bytes} bytes"
        )));
    }
    if text.chars().any(char::is_control) {
        return Err(WireError::new(format!(
            "Diagnostic {field} must not contain control characters"
        )));
    }
    Ok(())
}

/// Complete point-in-time state of a pipeline execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    definition: Definition,
    /// Overall status of the run.
    pub status: Status,
    /// Monotonic elapsed duration of the run in milliseconds.
    pub elapsed_ms: u64,
    jobs: BTreeMap<String, JobState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    attachments: Vec<AttachmentRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    diagnostics: Vec<DiagnosticHint>,
}

impl Snapshot {
    /// Creates an initial running snapshot with all declared jobs, cases, and steps set to [`Status::Pending`].
    pub fn new(definition: Definition) -> Result<Self, DefinitionError> {
        definition.validate()?;
        let jobs = definition
            .jobs()
            .map(|job| {
                let steps = job
                    .steps
                    .iter()
                    .map(|step| (step.id.clone(), Row::pending()))
                    .collect();
                let cases = job
                    .cases
                    .iter()
                    .map(|case| {
                        let case_steps = case
                            .steps
                            .iter()
                            .map(|step| (step.id.clone(), Row::pending()))
                            .collect();
                        (
                            case.id.clone(),
                            CaseState {
                                row: Row::pending(),
                                steps: case_steps,
                            },
                        )
                    })
                    .collect();
                (
                    job.id.clone(),
                    JobState {
                        row: Row::pending(),
                        steps,
                        cases,
                    },
                )
            })
            .collect();
        Ok(Self {
            definition,
            status: Status::Running,
            elapsed_ms: 0,
            jobs,
            attachments: Vec::new(),
            diagnostics: Vec::new(),
        })
    }

    /// Constructs a validated [`Snapshot`] from its definition, status, clock, and recorded job states.
    pub fn from_parts(
        definition: Definition,
        status: Status,
        elapsed_ms: u64,
        jobs: BTreeMap<String, JobState>,
    ) -> Result<Self, WireError> {
        Self::from_parts_with_attachments(definition, status, elapsed_ms, jobs, Vec::new())
    }

    /// Constructs a validated [`Snapshot`] including validated evidence attachments.
    pub fn from_parts_with_attachments(
        definition: Definition,
        status: Status,
        elapsed_ms: u64,
        jobs: BTreeMap<String, JobState>,
        attachments: Vec<AttachmentRecord>,
    ) -> Result<Self, WireError> {
        let snapshot = Self {
            definition,
            status,
            elapsed_ms,
            jobs,
            attachments,
            diagnostics: Vec::new(),
        };
        validate_snapshot(&snapshot)?;
        Ok(snapshot)
    }

    /// Returns the immutable pipeline [`Definition`] embedded in this snapshot.
    pub fn definition(&self) -> &Definition {
        &self.definition
    }

    pub(crate) fn definition_mut(&mut self) -> &mut Definition {
        &mut self.definition
    }

    /// Returns the recorded state map keyed by job ID.
    pub fn jobs(&self) -> &BTreeMap<String, JobState> {
        &self.jobs
    }

    pub(crate) fn jobs_mut(&mut self) -> &mut BTreeMap<String, JobState> {
        &mut self.jobs
    }

    /// Returns all recorded evidence attachments in arrival order.
    pub fn attachments(&self) -> &[AttachmentRecord] {
        &self.attachments
    }

    /// Iterates over attachments bound to a specific `(job_id, case_id, step_id)` target.
    pub fn attachments_for<'a>(
        &'a self,
        job_id: &'a str,
        case_id: Option<&'a str>,
        step_id: Option<&'a str>,
    ) -> impl Iterator<Item = &'a Attachment> {
        self.attachments
            .iter()
            .filter(move |record| {
                record.job_id == job_id
                    && record.case_id.as_deref() == case_id
                    && record.step_id.as_deref() == step_id
            })
            .map(|record| &record.attachment)
    }

    pub(crate) fn attachments_mut(&mut self) -> &mut Vec<AttachmentRecord> {
        &mut self.attachments
    }

    /// Returns all actionable failure diagnostics attached to this snapshot.
    pub fn diagnostics(&self) -> &[DiagnosticHint] {
        &self.diagnostics
    }

    /// Iterates over actionable diagnostics associated with `job_id`.
    pub fn diagnostics_for<'a>(
        &'a self,
        job_id: &'a str,
    ) -> impl Iterator<Item = &'a DiagnosticHint> {
        self.diagnostics
            .iter()
            .filter(move |hint| hint.job_id == job_id)
    }

    /// Validates and replaces the diagnostic hints attached to this snapshot.
    pub fn set_diagnostics(&mut self, diagnostics: Vec<DiagnosticHint>) -> Result<(), WireError> {
        if diagnostics.len() > MAX_DIAGNOSTICS_PER_RUN {
            return Err(WireError::new(format!(
                "Snapshot exceeds maximum of {MAX_DIAGNOSTICS_PER_RUN} diagnostics"
            )));
        }
        for hint in &diagnostics {
            hint.validate()?;
            if !self.jobs.contains_key(&hint.job_id) {
                return Err(WireError::new(format!(
                    "Diagnostic references unknown job {:?}",
                    hint.job_id
                )));
            }
        }
        self.diagnostics = diagnostics;
        Ok(())
    }

    /// Looks up a job row (`step = None`) or a direct step row (`step = Some(step_id)`).
    pub fn row(&self, job: &str, step: Option<&str>) -> Option<&Row> {
        let job = self.jobs.get(job)?;
        match step {
            Some(step) => job.steps.get(step),
            None => Some(&job.row),
        }
    }

    /// Looks up a case row (`step = None`) or a step row inside a case (`step = Some(step_id)`).
    pub fn case_row(&self, job: &str, case: &str, step: Option<&str>) -> Option<&Row> {
        let case = self.jobs.get(job)?.cases.get(case)?;
        match step {
            Some(step) => case.steps.get(step),
            None => Some(&case.row),
        }
    }

    /// Returns the current [`Status`] of `job`, if present.
    pub fn job_status(&self, job: &str) -> Option<Status> {
        self.row(job, None).map(|row| row.status)
    }

    /// Computes aggregate test counts separating test cases from empty skipped test jobs.
    pub fn summary(&self) -> RunSummary {
        let has_nested_cases = self
            .definition
            .jobs()
            .any(|job| job.is_test && !job.cases.is_empty());
        let mut retries_total = 0usize;
        for job_state in self.jobs.values() {
            retries_total = retries_total.saturating_add(job_state.row.retry_count());
            for step_row in job_state.steps.values() {
                retries_total = retries_total.saturating_add(step_row.retry_count());
            }
            for case_state in job_state.cases.values() {
                retries_total = retries_total.saturating_add(case_state.row.retry_count());
                for step_row in case_state.steps.values() {
                    retries_total = retries_total.saturating_add(step_row.retry_count());
                }
            }
        }
        let mut summary = RunSummary {
            cases_total: 0,
            cases_passed: 0,
            cases_failed: 0,
            cases_skipped: 0,
            cases_cancelled: 0,
            cases_flaky: 0,
            retries_total,
            jobs_skipped: 0,
            duration_ms: self.elapsed_ms,
        };
        for job in self.definition.jobs().filter(|job| job.is_test) {
            if !job.cases.is_empty() {
                for case in &job.cases {
                    summary.cases_total += 1;
                    if let Some(row) = self.case_row(&job.id, &case.id, None) {
                        match row.status {
                            Status::Passed => {
                                summary.cases_passed += 1;
                                if row.is_flaky() || self.case_has_retried_step(&job.id, &case.id) {
                                    summary.cases_flaky += 1;
                                }
                            }
                            Status::Failed => summary.cases_failed += 1,
                            Status::Skipped => summary.cases_skipped += 1,
                            Status::Cancelled => summary.cases_cancelled += 1,
                            _ => {}
                        }
                    }
                }
                continue;
            }
            let job_row = self.row(&job.id, None);
            let status = job_row.map(|row| row.status);
            if job.steps.is_empty() {
                if status == Some(Status::Skipped) {
                    summary.jobs_skipped += 1;
                    continue;
                }
                if has_nested_cases && status == Some(Status::Pending) {
                    continue;
                }
            }
            summary.cases_total += 1;
            match status {
                Some(Status::Passed) => {
                    summary.cases_passed += 1;
                    if job_row.is_some_and(Row::is_flaky) || self.job_has_retried_step(&job.id) {
                        summary.cases_flaky += 1;
                    }
                }
                Some(Status::Failed) => summary.cases_failed += 1,
                Some(Status::Skipped) => summary.cases_skipped += 1,
                Some(Status::Cancelled) => summary.cases_cancelled += 1,
                _ => {}
            }
        }
        summary
    }

    fn case_has_retried_step(&self, job_id: &str, case_id: &str) -> bool {
        self.jobs
            .get(job_id)
            .and_then(|job| job.cases.get(case_id))
            .is_some_and(|case| case.steps.values().any(Row::is_flaky))
    }

    fn job_has_retried_step(&self, job_id: &str) -> bool {
        self.jobs
            .get(job_id)
            .is_some_and(|job| job.steps.values().any(Row::is_flaky))
    }

    /// Returns the most specific running job/case/step label for live status summaries.
    pub fn active_label(&self) -> Option<String> {
        if self.status != Status::Running {
            return None;
        }
        for job in self.definition.jobs() {
            let Some(state) = self.jobs.get(&job.id) else {
                continue;
            };
            if state.row.status != Status::Running {
                continue;
            }
            for case in &job.cases {
                let Some(case_state) = state.cases.get(&case.id) else {
                    continue;
                };
                if case_state.row.status != Status::Running {
                    continue;
                }
                if let Some(step) = case.steps.iter().find(|step| {
                    case_state
                        .steps
                        .get(&step.id)
                        .is_some_and(|row| row.status == Status::Running)
                }) {
                    return Some(format!("{} › {}", case.title, step.title));
                }
                return Some(case.title.clone());
            }
            if let Some(step) = job.steps.iter().find(|step| {
                state
                    .steps
                    .get(&step.id)
                    .is_some_and(|row| row.status == Status::Running)
            }) {
                return Some(format!("{} › {}", job.title, step.title));
            }
            return Some(job.title.clone());
        }
        None
    }
}

/// Current schema version for compact pre-flight JSON summaries (`--json`).
pub const PREFLIGHT_SUMMARY_SCHEMA_VERSION: u32 = 1;

/// Compact failure entry emitted inside [`PreflightSummary`] for humans and AI agents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightFailure {
    /// Failing job identifier.
    pub job_id: String,
    /// Display title of the failing job.
    pub job_title: String,
    /// Optional failing nested case identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    /// Optional display title of the failing nested case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_title: Option<String>,
    /// Optional failing step identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    /// Optional display title of the failing step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_title: Option<String>,
    /// Typed failure category.
    pub kind: FailureKind,
    /// Duration of the failing item in milliseconds, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

/// Compact, deterministic pre-flight JSON summary designed for local inner loops and AI agents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightSummary {
    /// Compact pre-flight summary schema version; must equal [`PREFLIGHT_SUMMARY_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Pipeline display title.
    pub title: String,
    /// Terminal run status.
    pub status: Status,
    /// Total elapsed wall-clock duration in milliseconds.
    pub elapsed_ms: u64,
    /// Total jobs in the pipeline definition.
    pub jobs_total: usize,
    /// Jobs that passed.
    pub jobs_passed: usize,
    /// Jobs that failed.
    pub jobs_failed: usize,
    /// Jobs that were skipped.
    pub jobs_skipped: usize,
    /// Jobs that were cancelled.
    pub jobs_cancelled: usize,
    /// Total test cases (or flat test jobs).
    pub cases_total: usize,
    /// Passing test cases.
    pub cases_passed: usize,
    /// Failing test cases.
    pub cases_failed: usize,
    /// Skipped test cases.
    pub cases_skipped: usize,
    /// Flaky test cases (passed after retry).
    pub cases_flaky: usize,
    /// Bounded list of failed jobs, cases, or steps (`<= MAX_PREFLIGHT_SUMMARY_FAILURES`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<PreflightFailure>,
    /// Count of additional failures omitted due to [`MAX_PREFLIGHT_SUMMARY_FAILURES`].
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub failures_truncated: usize,
    /// Bounded actionable diagnostics derived for failed items (`<= MAX_DIAGNOSTICS_PER_RUN`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<DiagnosticHint>,
    /// Exact command to re-run only failed/cancelled jobs when the run did not pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rerun_command: Option<String>,
    /// Path to the persisted `snapshot.json` artifact, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_path: Option<String>,
    /// Path to the persisted standalone offline `index.html` report, when generated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_path: Option<String>,
}

fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

impl PreflightSummary {
    /// Validates schema version and protocol bounds on this [`PreflightSummary`].
    pub fn validate(&self) -> Result<(), WireError> {
        if self.schema_version != PREFLIGHT_SUMMARY_SCHEMA_VERSION {
            return Err(WireError::new(format!(
                "Expected preflight summary schema_version {PREFLIGHT_SUMMARY_SCHEMA_VERSION}, got {}",
                self.schema_version
            )));
        }
        if self.failures.len() > MAX_PREFLIGHT_SUMMARY_FAILURES {
            return Err(WireError::new(format!(
                "Preflight summary exceeds maximum of {MAX_PREFLIGHT_SUMMARY_FAILURES} failures"
            )));
        }
        for failure in &self.failures {
            if !valid_id(&failure.job_id) {
                return Err(WireError::new(format!(
                    "Invalid failing job_id {:?} in preflight summary",
                    failure.job_id
                )));
            }
            if let Some(case_id) = &failure.case_id
                && !valid_id(case_id)
            {
                return Err(WireError::new(format!(
                    "Invalid failing case_id {case_id:?} in preflight summary"
                )));
            }
            if let Some(step_id) = &failure.step_id
                && !valid_id(step_id)
            {
                return Err(WireError::new(format!(
                    "Invalid failing step_id {step_id:?} in preflight summary"
                )));
            }
        }
        if self.diagnostics.len() > MAX_DIAGNOSTICS_PER_RUN {
            return Err(WireError::new(format!(
                "Preflight summary exceeds maximum of {MAX_DIAGNOSTICS_PER_RUN} diagnostics"
            )));
        }
        for hint in &self.diagnostics {
            hint.validate()?;
        }
        Ok(())
    }

    /// Parses and validates a [`PreflightSummary`] from JSON while enforcing `deny_unknown_fields`
    /// and [`MAX_PREFLIGHT_SUMMARY_FAILURES`].
    pub fn decode_json(bytes: &[u8]) -> Result<Self, WireError> {
        let summary: Self = serde_json::from_slice(bytes)?;
        summary.validate()?;
        Ok(summary)
    }

    /// Encodes this [`PreflightSummary`] as compact single-line JSON after validation.
    pub fn encode_json(&self) -> Result<String, WireError> {
        self.validate()?;
        Ok(serde_json::to_string(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definition() -> Definition {
        let job = |id: &str, dependencies: Vec<String>| Job {
            id: id.into(),
            title: id.into(),
            is_test: true,
            dependencies,
            steps: vec![Step {
                id: "check".into(),
                title: "Check".into(),
            }],
            cases: vec![],
            matrix_group: None,
            matrix_values: BTreeMap::new(),
            origin: JobOrigin::Static,
        };
        Definition {
            title: "Sample flow".into(),
            description: "A caller-defined flow".into(),
            columns: vec![
                Column {
                    title: "Build".into(),
                    jobs: vec![job("compile", vec![])],
                },
                Column {
                    title: "Verify".into(),
                    jobs: vec![job("unit-tests", vec!["compile".into()])],
                },
            ],
        }
    }

    #[test]
    fn active_durations_advance_and_completed_durations_do_not() {
        let mut row = Row::pending();
        assert_eq!(row.duration_at(120), None);
        row.started_ms = Some(120);
        row.status = Status::Running;
        assert_eq!(row.duration_at(100), Some(0));
        assert_eq!(row.duration_at(241), Some(121));
        row.status = Status::Passed;
        row.duration_ms = Some(150);
        assert_eq!(row.duration_at(500), Some(150));
    }

    #[test]
    fn caller_defined_snapshot_round_trips_with_stable_ids() {
        let definition = definition();
        let snapshot = Snapshot::new(definition.clone()).expect("valid definition");
        assert_eq!(snapshot.definition(), &definition);
        assert_eq!(snapshot.job_status("unit-tests"), Some(Status::Pending));
        assert!(snapshot.row("unit-tests", Some("check")).is_some());
        assert!(snapshot.row("unit-tests", Some("missing")).is_none());
        let json = serde_json::to_string(&snapshot).expect("encode snapshot");
        assert!(!json.contains("\"cases\""));
        assert_eq!(
            serde_json::from_str::<Snapshot>(&json).expect("decode snapshot"),
            snapshot
        );
    }

    #[test]
    fn nested_cases_initialize_count_and_report_active_label() {
        let definition = Definition {
            title: "Web regression".into(),
            description: "Grouped by aspect and case".into(),
            columns: vec![Column {
                title: "Regression".into(),
                jobs: vec![Job {
                    id: "errors-recovery".into(),
                    title: "Errors & recovery".into(),
                    is_test: true,
                    dependencies: vec![],
                    steps: vec![],
                    cases: vec![
                        Case {
                            id: "menu-races".into(),
                            title: "Controlled Menu Builder writes".into(),
                            steps: vec![Step {
                                id: "retry-create".into(),
                                title: "Menu Create retry".into(),
                            }],
                        },
                        Case {
                            id: "dns-races".into(),
                            title: "DNS reload races".into(),
                            steps: vec![],
                        },
                    ],
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                }],
            }],
        };
        assert_eq!(definition.test_case_count(), 2);

        let mut snapshot = Snapshot::new(definition).expect("valid nested definition");
        assert_eq!(snapshot.active_label(), None);

        let job = snapshot.jobs_mut().get_mut("errors-recovery").unwrap();
        job.row = Row::running(0);
        assert_eq!(
            snapshot.active_label().as_deref(),
            Some("Errors & recovery")
        );

        snapshot
            .jobs_mut()
            .get_mut("errors-recovery")
            .unwrap()
            .cases
            .get_mut("menu-races")
            .unwrap()
            .row = Row::running(10);
        assert_eq!(
            snapshot.active_label().as_deref(),
            Some("Controlled Menu Builder writes")
        );

        snapshot
            .jobs_mut()
            .get_mut("errors-recovery")
            .unwrap()
            .cases
            .get_mut("menu-races")
            .unwrap()
            .steps
            .insert("retry-create".into(), Row::running(20));
        assert_eq!(
            snapshot.active_label().as_deref(),
            Some("Controlled Menu Builder writes › Menu Create retry")
        );
        assert_eq!(
            snapshot
                .case_row("errors-recovery", "menu-races", Some("retry-create"))
                .map(|row| row.status),
            Some(Status::Running)
        );

        // Empty skipped test job is counted under `jobs_skipped`, not `cases_skipped`.
        let mut with_empty_aspect = Definition {
            title: "Suite".into(),
            description: "Separates skipped empty jobs from test cases".into(),
            columns: vec![Column {
                title: "Regression".into(),
                jobs: vec![
                    Job {
                        id: "auth".into(),
                        title: "Auth".into(),
                        is_test: true,
                        dependencies: vec![],
                        steps: vec![],
                        cases: vec![
                            Case {
                                id: "login".into(),
                                title: "Login".into(),
                                steps: vec![],
                            },
                            Case {
                                id: "logout".into(),
                                title: "Logout".into(),
                                steps: vec![],
                            },
                        ],
                        matrix_group: None,
                        matrix_values: BTreeMap::new(),
                        origin: JobOrigin::Static,
                    },
                    Job {
                        id: "performance".into(),
                        title: "Performance".into(),
                        is_test: true,
                        dependencies: vec![],
                        steps: vec![],
                        cases: vec![],
                        matrix_group: None,
                        matrix_values: BTreeMap::new(),
                        origin: JobOrigin::Static,
                    },
                ],
            }],
        };
        assert_eq!(with_empty_aspect.test_case_count(), 2);
        let mut snap = Snapshot::new(with_empty_aspect.clone()).unwrap();
        snap.elapsed_ms = 500;
        snap.status = Status::Passed;
        let auth = snap.jobs_mut().get_mut("auth").unwrap();
        auth.row = Row::completed(Status::Passed, 0, 500);
        auth.cases.get_mut("login").unwrap().row = Row::completed(Status::Passed, 0, 250);
        auth.cases.get_mut("logout").unwrap().row = Row::skipped(Some(SkipReason::ConditionFalse));
        snap.jobs_mut().get_mut("performance").unwrap().row =
            Row::skipped(Some(SkipReason::Filtered));
        assert_eq!(
            snap.summary(),
            RunSummary {
                cases_total: 2,
                cases_passed: 1,
                cases_failed: 0,
                cases_skipped: 1,
                cases_cancelled: 0,
                cases_flaky: 0,
                retries_total: 0,
                jobs_skipped: 1,
                duration_ms: 500,
            }
        );

        // Cancelled nested cases are tracked distinctly in `cases_cancelled`.
        let mut cancelled_snap = snap.clone();
        cancelled_snap.status = Status::Cancelled;
        let cancelled_auth = cancelled_snap.jobs_mut().get_mut("auth").unwrap();
        cancelled_auth.row.status = Status::Cancelled;
        cancelled_auth.cases.get_mut("logout").unwrap().row =
            Row::completed(Status::Cancelled, 250, 150);
        assert_eq!(
            cancelled_snap.summary(),
            RunSummary {
                cases_total: 2,
                cases_passed: 1,
                cases_failed: 0,
                cases_skipped: 0,
                cases_cancelled: 1,
                cases_flaky: 0,
                retries_total: 0,
                jobs_skipped: 1,
                duration_ms: 500,
            }
        );

        // Flat test job without nested cases still counts as 1 test item when executed.
        with_empty_aspect.columns[0].jobs.remove(0);
        assert_eq!(with_empty_aspect.test_case_count(), 1);
    }

    #[test]
    fn rejects_invalid_or_duplicate_ids_and_dependencies() {
        let mut malformed = definition();
        malformed.columns[1].jobs[0].id = "invalid id".into();
        assert!(Snapshot::new(malformed).is_err());

        let mut duplicate = definition();
        duplicate.columns[1].jobs[0].id = "compile".into();
        assert!(Snapshot::new(duplicate).is_err());

        let mut duplicate_step = definition();
        let steps = &mut duplicate_step.columns[1].jobs[0].steps;
        steps.push(steps[0].clone());
        assert!(Snapshot::new(duplicate_step).is_err());

        let mut duplicate_case = definition();
        duplicate_case.columns[1].jobs[0].cases = vec![
            Case {
                id: "case-a".into(),
                title: "Case A".into(),
                steps: vec![],
            },
            Case {
                id: "case-a".into(),
                title: "Case A duplicate".into(),
                steps: vec![],
            },
        ];
        assert!(Snapshot::new(duplicate_case).is_err());

        let mut duplicate_case_step = definition();
        duplicate_case_step.columns[1].jobs[0].cases = vec![Case {
            id: "case-a".into(),
            title: "Case A".into(),
            steps: vec![
                Step {
                    id: "s1".into(),
                    title: "Step 1".into(),
                },
                Step {
                    id: "s1".into(),
                    title: "Step 1 dup".into(),
                },
            ],
        }];
        assert!(Snapshot::new(duplicate_case_step).is_err());

        let mut missing = definition();
        missing.columns[1].jobs[0].dependencies = vec!["missing".into()];
        assert!(Snapshot::new(missing).is_err());

        let mut backward = definition();
        backward.columns[0].jobs[0].dependencies = vec!["unit-tests".into()];
        assert!(Snapshot::new(backward).is_err());
    }

    #[test]
    fn enforces_structural_quotas_in_definition_validation() {
        let single_job = |id: String| Job {
            id,
            title: "Job".into(),
            is_test: true,
            dependencies: vec![],
            steps: vec![],
            cases: vec![],
            matrix_group: None,
            matrix_values: BTreeMap::new(),
            origin: JobOrigin::Static,
        };

        // Exceeding MAX_COLUMNS.
        let too_many_columns = Definition {
            title: "Columns".into(),
            description: "Quota test".into(),
            columns: (0..=MAX_COLUMNS)
                .map(|i| Column {
                    title: format!("Stage {i}"),
                    jobs: vec![single_job(format!("job-{i}"))],
                })
                .collect(),
        };
        assert!(too_many_columns.validate().is_err());

        // Exceeding MAX_JOBS.
        let too_many_jobs = Definition {
            title: "Jobs".into(),
            description: "Quota test".into(),
            columns: vec![Column {
                title: "Stage".into(),
                jobs: (0..=MAX_JOBS)
                    .map(|i| single_job(format!("j-{i}")))
                    .collect(),
            }],
        };
        assert!(too_many_jobs.validate().is_err());

        // Exceeding MAX_CASES_PER_JOB.
        let too_many_cases_in_job = Definition {
            title: "Cases".into(),
            description: "Quota test".into(),
            columns: vec![Column {
                title: "Stage".into(),
                jobs: vec![Job {
                    id: "j0".into(),
                    title: "Job 0".into(),
                    is_test: true,
                    dependencies: vec![],
                    steps: vec![],
                    cases: (0..=MAX_CASES_PER_JOB)
                        .map(|i| Case {
                            id: format!("c-{i}"),
                            title: format!("Case {i}"),
                            steps: vec![],
                        })
                        .collect(),
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                }],
            }],
        };
        assert!(too_many_cases_in_job.validate().is_err());

        // Exceeding MAX_STEPS_PER_CONTAINER.
        let too_many_steps_in_job = Definition {
            title: "Steps".into(),
            description: "Quota test".into(),
            columns: vec![Column {
                title: "Stage".into(),
                jobs: vec![Job {
                    id: "j0".into(),
                    title: "Job 0".into(),
                    is_test: true,
                    dependencies: vec![],
                    steps: (0..=MAX_STEPS_PER_CONTAINER)
                        .map(|i| Step {
                            id: format!("s-{i}"),
                            title: format!("Step {i}"),
                        })
                        .collect(),
                    cases: vec![],
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                }],
            }],
        };
        assert!(too_many_steps_in_job.validate().is_err());

        // Exceeding MAX_TOTAL_CASES across multiple jobs (each within MAX_CASES_PER_JOB).
        let jobs_needed = (MAX_TOTAL_CASES / MAX_CASES_PER_JOB) + 1;
        let too_many_total_cases = Definition {
            title: "Total cases".into(),
            description: "Quota test".into(),
            columns: vec![Column {
                title: "Stage".into(),
                jobs: (0..jobs_needed)
                    .map(|j| Job {
                        id: format!("j-{j}"),
                        title: format!("Job {j}"),
                        is_test: true,
                        dependencies: vec![],
                        steps: vec![],
                        cases: (0..MAX_CASES_PER_JOB)
                            .map(|c| Case {
                                id: format!("c-{c}"),
                                title: format!("Case {c}"),
                                steps: vec![],
                            })
                            .collect(),
                        matrix_group: None,
                        matrix_values: BTreeMap::new(),
                        origin: JobOrigin::Static,
                    })
                    .collect(),
            }],
        };
        assert!(too_many_total_cases.validate().is_err());

        // Exceeding MAX_TOTAL_STEPS across multiple jobs (each within MAX_STEPS_PER_CONTAINER).
        let step_jobs = (MAX_TOTAL_STEPS / MAX_STEPS_PER_CONTAINER) + 1;
        let too_many_total_steps = Definition {
            title: "Total steps".into(),
            description: "Quota test".into(),
            columns: vec![Column {
                title: "Stage".into(),
                jobs: (0..step_jobs)
                    .map(|j| Job {
                        id: format!("j-{j}"),
                        title: format!("Job {j}"),
                        is_test: true,
                        dependencies: vec![],
                        steps: (0..MAX_STEPS_PER_CONTAINER)
                            .map(|s| Step {
                                id: format!("s-{s}"),
                                title: format!("Step {s}"),
                            })
                            .collect(),
                        cases: vec![],
                        matrix_group: None,
                        matrix_values: BTreeMap::new(),
                        origin: JobOrigin::Static,
                    })
                    .collect(),
            }],
        };
        assert!(too_many_total_steps.validate().is_err());
    }

    #[test]
    fn from_parts_accepts_valid_snapshots_and_rejects_broken_invariants() {
        let def = definition();
        let valid = Snapshot::from_parts(
            def.clone(),
            Status::Passed,
            100,
            BTreeMap::from([
                (
                    "compile".into(),
                    JobState {
                        row: Row::completed(Status::Passed, 0, 40),
                        steps: BTreeMap::from([(
                            "check".into(),
                            Row::completed(Status::Passed, 0, 40),
                        )]),
                        cases: BTreeMap::new(),
                    },
                ),
                (
                    "unit-tests".into(),
                    JobState {
                        row: Row::completed(Status::Passed, 40, 60),
                        steps: BTreeMap::from([(
                            "check".into(),
                            Row::completed(Status::Passed, 40, 60),
                        )]),
                        cases: BTreeMap::new(),
                    },
                ),
            ]),
        );
        assert!(valid.is_ok());

        // Missing job state must be rejected.
        let missing_job = Snapshot::from_parts(def, Status::Passed, 100, BTreeMap::new());
        assert!(missing_job.is_err());
    }

    #[test]
    fn preflight_summary_round_trips_and_enforces_limits_and_unknown_fields() {
        let summary = PreflightSummary {
            schema_version: PREFLIGHT_SUMMARY_SCHEMA_VERSION,
            title: "CI".into(),
            status: Status::Failed,
            elapsed_ms: 420,
            jobs_total: 2,
            jobs_passed: 1,
            jobs_failed: 1,
            jobs_skipped: 0,
            jobs_cancelled: 0,
            cases_total: 2,
            cases_passed: 1,
            cases_failed: 1,
            cases_skipped: 0,
            cases_flaky: 0,
            failures: vec![PreflightFailure {
                job_id: "unit-tests".into(),
                job_title: "Unit tests".into(),
                case_id: None,
                case_title: None,
                step_id: Some("check".into()),
                step_title: Some("Check".into()),
                kind: FailureKind::Assertion,
                duration_ms: Some(120),
            }],
            failures_truncated: 0,
            diagnostics: vec![DiagnosticHint {
                job_id: "unit-tests".into(),
                case_id: None,
                step_id: Some("check".into()),
                code: "assertion_failed".into(),
                origin: FailureOrigin::NewRegression,
                summary: "Step 'Check' failed an assertion".into(),
                probable_cause: "Previously passing test failed after recent code changes.".into(),
                suggested_fixes: vec!["Inspect the assertion diff and re-run locally.".into()],
                rerun_command: Some(
                    "kat0-pipeline exec --history-db .kat0/history.db --rerun-failed latest kat0-pipeline.toml"
                        .into(),
                ),
                last_passed_git_sha: Some("0123456789abcdef0123456789abcdef01234567".into()),
                source_file: Some("src/api/auth.rs".into()),
                source_line: Some(42),
            }],
            rerun_command: Some(
                "kat0-pipeline exec --history-db .kat0/history.db --rerun-failed latest kat0-pipeline.toml"
                    .into(),
            ),
            snapshot_path: Some("out/snapshot.json".into()),
            report_path: Some("out/index.html".into()),
        };

        let encoded = summary.encode_json().unwrap();
        assert!(!encoded.contains('\n'));
        assert_eq!(
            PreflightSummary::decode_json(encoded.as_bytes()).unwrap(),
            summary
        );

        // Reject unknown fields (deny_unknown_fields).
        let with_unknown = encoded.replace("\"elapsed_ms\":420", "\"elapsed_ms\":420,\"extra\":1");
        assert!(PreflightSummary::decode_json(with_unknown.as_bytes()).is_err());

        // Reject wrong schema version.
        let mut wrong_version = summary.clone();
        wrong_version.schema_version = 99;
        assert!(wrong_version.validate().is_err());

        // Reject exceeding MAX_PREFLIGHT_SUMMARY_FAILURES.
        let mut too_many = summary;
        too_many.failures = (0..=MAX_PREFLIGHT_SUMMARY_FAILURES)
            .map(|idx| PreflightFailure {
                job_id: format!("job-{idx}"),
                job_title: format!("Job {idx}"),
                case_id: None,
                case_title: None,
                step_id: None,
                step_title: None,
                kind: FailureKind::Execution,
                duration_ms: None,
            })
            .collect();
        assert!(too_many.validate().is_err());
    }

    #[test]
    fn validates_diagnostic_hints_and_snapshot_bounds() {
        let def = Definition {
            title: "Diag Test".into(),
            description: "Bounds".into(),
            columns: vec![Column {
                title: "Verify".into(),
                jobs: vec![Job {
                    id: "unit".into(),
                    title: "Unit".into(),
                    is_test: true,
                    dependencies: vec![],
                    steps: vec![Step {
                        id: "run".into(),
                        title: "Run".into(),
                    }],
                    cases: vec![],
                    matrix_group: None,
                    matrix_values: BTreeMap::new(),
                    origin: JobOrigin::Static,
                }],
            }],
        };
        let mut snap = Snapshot::new(def).unwrap();
        let valid_hint = DiagnosticHint {
            job_id: "unit".into(),
            case_id: None,
            step_id: Some("run".into()),
            code: "step_timeout".into(),
            origin: FailureOrigin::EnvironmentIssue,
            summary: "Step 'Run' timed out".into(),
            probable_cause: "Step exceeded configured timeout.".into(),
            suggested_fixes: vec!["Increase timeout_ms or inspect deadlock.".into()],
            rerun_command: Some("kat0-pipeline exec kat0-pipeline.toml".into()),
            last_passed_git_sha: Some("abcdef123456".into()),
            source_file: Some("tests/integration/api.rs".into()),
            source_line: Some(88),
        };
        snap.set_diagnostics(vec![valid_hint.clone()]).unwrap();
        assert_eq!(snap.diagnostics().len(), 1);
        assert_eq!(snap.diagnostics_for("unit").count(), 1);

        // Backward-compatible deserialization omitting optional git_sha/source fields.
        let legacy_json = serde_json::json!({
            "job_id": "unit",
            "code": "step_timeout",
            "origin": "environment_issue",
            "summary": "Timed out",
            "probable_cause": "Timeout fired"
        });
        let parsed: DiagnosticHint = serde_json::from_value(legacy_json).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.last_passed_git_sha, None);
        assert_eq!(parsed.source_file, None);
        assert_eq!(parsed.source_line, None);

        // Invalid git_sha, source_file traversal/absolute/URL, and invalid source_line rejected.
        let mut bad_sha = valid_hint.clone();
        bad_sha.last_passed_git_sha = Some("not-hex!".into());
        assert!(bad_sha.validate().is_err());

        for bad_file in [
            "",
            "/etc/passwd",
            "../secret.rs",
            "a/../b.rs",
            "a\\b.rs",
            "https://evil.example/a.rs",
        ] {
            let mut bad_src = valid_hint.clone();
            bad_src.source_file = Some(bad_file.into());
            assert!(bad_src.validate().is_err(), "accepted {bad_file}");
        }

        let mut zero_line = valid_hint.clone();
        zero_line.source_line = Some(0);
        assert!(zero_line.validate().is_err());

        let mut line_without_file = valid_hint.clone();
        line_without_file.source_file = None;
        line_without_file.source_line = Some(10);
        assert!(line_without_file.validate().is_err());

        // Unknown job rejected.
        let mut unknown_job = valid_hint.clone();
        unknown_job.job_id = "missing".into();
        assert!(snap.set_diagnostics(vec![unknown_job]).is_err());

        // Exceeding MAX_SUGGESTED_FIXES rejected.
        let mut too_many_fixes = valid_hint.clone();
        too_many_fixes.suggested_fixes = (0..=MAX_SUGGESTED_FIXES)
            .map(|i| format!("Fix {i}"))
            .collect();
        assert!(too_many_fixes.validate().is_err());

        // Control chars rejected.
        let mut bad_ctrl = valid_hint.clone();
        bad_ctrl.summary = "bad\nline".into();
        assert!(bad_ctrl.validate().is_err());

        // Exceeding MAX_DIAGNOSTICS_PER_RUN rejected.
        let overflow: Vec<_> = (0..=MAX_DIAGNOSTICS_PER_RUN)
            .map(|_| valid_hint.clone())
            .collect();
        assert!(snap.set_diagnostics(overflow).is_err());
    }
}
