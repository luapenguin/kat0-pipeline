// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    limits::MAX_DIAGNOSTICS_PER_RUN,
    v2::{WireError, validate_snapshot},
};

use super::{
    attachment::{Attachment, AttachmentRecord, DiagnosticHint},
    definition::{Definition, DefinitionError, Job},
    status::{FailureKind, SkipReason, Status},
};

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

/// Recorded execution state for a single [`super::Case`] and its steps.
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
